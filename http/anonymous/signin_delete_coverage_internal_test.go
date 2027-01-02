package anonymoushttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func TestFailureNamesItsCode(t *testing.T) {
	if got := (failure{status: 403, code: "denied"}).Error(); got != "anonymoushttp.denied" {
		t.Fatal("failure lost its code", got)
	}
}

func TestRateErrorRefusesAnUnallowedResultWithoutError(t *testing.T) {
	if err := rateError(identityhttp.AuthRateResult{}, nil); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("a refused rate result without an error was admitted", err)
	}
	if err := rateError(identityhttp.AuthRateResult{Allowed: true}, errors.New("rate outage")); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("a rate outage was admitted", err)
	}
	if err := rateError(identityhttp.AuthRateResult{Allowed: true}, nil); err != nil {
		t.Fatal("an allowed rate result was refused", err)
	}
}

// liveGuestIssue is a committed guest issuance stamped at now with an issued
// cookie that matches policy.
func liveGuestIssue(t *testing.T, policy session.CookiePolicy, now time.Time) session.IssueResult {
	t.Helper()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	token, _ := session.NewToken(32)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(key, "tenant-a")
	record, err := session.NewSession(session.SessionSpec{SessionID: "guest-session", FamilyID: "guest-family", TenantID: "tenant-a", UserID: "guest-user", Audience: "guest-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationAnonymous, AnonymousAt: now}, IssuedAt: now, LastActivityAt: now})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := policy.Attributes(remember, now, now.Add(remember.AbsoluteTTL()))
	if err != nil {
		t.Fatal(err)
	}
	return session.IssueResult{CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: token, Cookie: cookie}
}

func TestSessionDeliveryRefusesUnprovenIssuance(t *testing.T) {
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_guest", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	csrf := func() session.CSRFToken { token, _ := session.NewCSRFToken(); return token }
	spec := func(issue session.IssueResult) session.SessionSpec { s, _ := issue.Session.Bindings(); return s }
	live := liveGuestIssue(t, policy, now)
	if cookie, token, err := sessionDelivery(policy, live, spec(live), csrf(), now); err != nil || cookie == "" || token == "" {
		t.Fatal("a live guest issuance was not delivered", err)
	}
	for name, deliver := range map[string]func() (string, string, error){
		"zero session": func() (string, string, error) {
			return sessionDelivery(policy, session.IssueResult{CommitOutcome: identity.CommitOutcomeCommitted}, session.SessionSpec{}, csrf(), now)
		},
		"zero policy": func() (string, string, error) {
			issue := liveGuestIssue(t, policy, now)
			return sessionDelivery(session.CookiePolicy{}, issue, spec(issue), csrf(), now)
		},
	} {
		if cookie, token, err := deliver(); !errors.Is(err, identityhttp.ErrUnavailable) || cookie != "" || token != "" {
			t.Fatal("an unproven guest issuance was delivered", name, err)
		}
	}
}

// flushErrorRecorder is a final-status recorder whose writer also offers the
// error-returning flush.
type flushErrorRecorder struct{ *httptest.ResponseRecorder }

func (w flushErrorRecorder) FlushError() error { w.Flush(); return nil }

func TestBrowserPipelineFlushAfterCommitWithdrawsALateResult(t *testing.T) {
	for name, flush := range map[string]func(http.ResponseWriter){
		"flush":       func(w http.ResponseWriter) { w.(http.Flusher).Flush() },
		"flush error": func(w http.ResponseWriter) { _ = http.NewResponseController(w).Flush() },
	} {
		revoked := false
		p := &browserPipeline{pipeline: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			// A result armed after the status committed was never delivered.
			a := attemptFor(r)
			if a == nil {
				t.Error("the pipeline installed no attempt")
				return
			}
			a.cookies, a.csrf, a.fresh = []string{"guest=1"}, "synchronizer", func() bool { return true }
			a.revoke = func() { revoked = true }
			flush(w)
		})}
		w := flushErrorRecorder{httptest.NewRecorder()}
		p.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
		if w.Code != http.StatusOK || !revoked || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("a flush after commit delivered a late result", name, w.Code, w.Header())
		}
	}
}

func TestBrowserPipelineRefusesAnEmptyRebind(t *testing.T) {
	for _, p := range []*browserPipeline{nil, {}} {
		if h, err := p.WithOperationMiddleware(nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an empty anonymous pipeline was rebound", err)
		}
	}
}
