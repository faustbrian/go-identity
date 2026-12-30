package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type selfRevokeFunc func(context.Context, sessionhttp.SelfRevokeInput, func(context.Context, identity.UserID) error) (sessionhttp.SelfRevokeResult, error)

func (f selfRevokeFunc) RevokeWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeInput, admit func(context.Context, identity.UserID) error) (sessionhttp.SelfRevokeResult, error) {
	return f(ctx, in, admit)
}

// refusingSubjectRate allows IP admission and answers subject admission with
// a refusal that carries no error.
type refusingSubjectRate struct{ selfRevokeRate }

func (s *refusingSubjectRate) AdmitSessionRevokeOneSubject(context.Context, identityhttp.NetworkFacts, identity.UserID) (identityhttp.AuthRateResult, error) {
	s.subject++
	return identityhttp.AuthRateResult{}, nil
}

func selfRevokeConfig(t *testing.T, owner sessionhttp.SelfRevokeOwner, rate sessionhttp.SelfRevokeRate) sessionhttp.SelfRevokeConfig {
	t.Helper()
	_, _, config := adminStatusFixture(t)
	return sessionhttp.SelfRevokeConfig{Network: config.Network, TrustedOrigins: config.TrustedOrigins, OriginalCookieName: config.OriginalCookieName, Native: owner, Rate: rate, MaximumDuration: config.MaximumDuration}
}

func TestSelfRevokeConstructionRefusesInvalidPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*sessionhttp.SelfRevokeConfig)
	}{
		{"no owner", func(c *sessionhttp.SelfRevokeConfig) { c.Native = nil }},
		{"no duration", func(c *sessionhttp.SelfRevokeConfig) { c.MaximumDuration = 0 }},
		{"cookie not host-prefixed", func(c *sessionhttp.SelfRevokeConfig) { c.OriginalCookieName = "identity_session" }},
		{"impersonation cookie", func(c *sessionhttp.SelfRevokeConfig) { c.OriginalCookieName = "__Host-identity_impersonation" }},
		{"no tenant hosts", func(c *sessionhttp.SelfRevokeConfig) { c.Network.TenantHosts = nil }},
		{"plaintext trusted origin", func(c *sessionhttp.SelfRevokeConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := selfRevokeConfig(t, &selfRevokeOwner{}, &selfRevokeRate{})
			tc.mutate(&c)
			op, err := sessionhttp.NewSelfRevokeOperation(c)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || op.Handler != nil {
				t.Fatalf("err=%v handler=%v", err, op.Handler != nil)
			}
		})
	}
}

// Each refusal keeps its own status and code, and an owner answer that does
// not match the original command or carries no success is never published as
// one.
func TestSelfRevokeRefusesEachStage(t *testing.T) {
	recovery := func(in sessionhttp.SelfRevokeInput) identity.RecoveryQuery {
		return identity.RecoveryQuery{CommandID: in.CommandID, TenantID: in.TenantID, UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: "identity.session.revoke-one", RecordID: in.SessionID}
	}
	answer := func(result func(sessionhttp.SelfRevokeInput) sessionhttp.SelfRevokeResult, err error) sessionhttp.SelfRevokeOwner {
		return selfRevokeFunc(func(ctx context.Context, in sessionhttp.SelfRevokeInput, admit func(context.Context, identity.UserID) error) (sessionhttp.SelfRevokeResult, error) {
			if err := admit(ctx, "user-a"); err != nil {
				return sessionhttp.SelfRevokeResult{}, err
			}
			return result(in), err
		})
	}
	none := func(sessionhttp.SelfRevokeInput) sessionhttp.SelfRevokeResult { return sessionhttp.SelfRevokeResult{} }
	var sent, claimed identity.CommandID
	for _, tc := range []struct {
		name        string
		owner       sessionhttp.SelfRevokeOwner
		rate        sessionhttp.SelfRevokeRate
		mutate      func(*http.Request)
		status      int
		body, retry string
	}{
		{"unparseable peer", &selfRevokeOwner{}, &selfRevokeRate{}, func(r *http.Request) { r.RemoteAddr = "not-a-peer" }, 421, `{"commitOutcome":"none","error":"misdirected_request"}`, ""},
		{"malformed session token", &selfRevokeOwner{}, &selfRevokeRate{}, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"commitOutcome":"none","error":"invalid_request"}`, ""},
		{"malformed body", &selfRevokeOwner{}, &selfRevokeRate{}, func(r *http.Request) {
			r.Body, r.ContentLength = http.NoBody, 0
		}, 400, `{"commitOutcome":"none","error":"invalid_request"}`, ""},
		{"subject refused without error", &selfRevokeOwner{}, &refusingSubjectRate{}, nil, 503, `{"commitOutcome":"none","error":"unavailable"}`, ""},
		{"recovery for another tenant", answer(func(in sessionhttp.SelfRevokeInput) sessionhttp.SelfRevokeResult {
			q := recovery(in)
			q.TenantID, sent = "tenant-b", in.CommandID
			return sessionhttp.SelfRevokeResult{Revoked: true, CommandID: in.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, Recovery: q}
		}, nil), &selfRevokeRate{}, nil, 503, `{"commandID":"ID","commitOutcome":"unknown","error":"unavailable"}`, ""},
		{"another command", answer(func(in sessionhttp.SelfRevokeInput) sessionhttp.SelfRevokeResult {
			other, _ := identity.NewCommandID()
			sent, claimed = in.CommandID, other
			q := recovery(in)
			q.CommandID = other
			return sessionhttp.SelfRevokeResult{Revoked: true, CommandID: other, CommitOutcome: identity.CommitOutcomeCommitted, Recovery: q}
		}, nil), &selfRevokeRate{}, nil, 503, `{"commandID":"ID","commitOutcome":"unknown","error":"unavailable"}`, ""},
		{"owner conflict", answer(none, identity.ConflictError{}), &selfRevokeRate{}, nil, 409, `{"commitOutcome":"none","error":"conflict"}`, ""},
		{"conflict outcome", answer(func(sessionhttp.SelfRevokeInput) sessionhttp.SelfRevokeResult {
			return sessionhttp.SelfRevokeResult{CommitOutcome: identity.CommitOutcomeConflict}
		}, identityhttp.ErrUnavailable), &selfRevokeRate{}, nil, 409, `{"commitOutcome":"none","error":"conflict"}`, ""},
		{"in progress", answer(func(sessionhttp.SelfRevokeInput) sessionhttp.SelfRevokeResult {
			return sessionhttp.SelfRevokeResult{CommitOutcome: identity.CommitOutcomeInProgress, RetryAfter: 1500 * time.Millisecond}
		}, identityhttp.ErrUnavailable), &selfRevokeRate{}, nil, 409, `{"commitOutcome":"none","error":"in_progress"}`, "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, claimed = "", ""
			op, err := sessionhttp.NewSelfRevokeOperation(selfRevokeConfig(t, tc.owner, tc.rate))
			r := selfRevokeRequest()
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			descriptorHandler(t, op, err).ServeHTTP(w, r)
			if claimed != "" && strings.Contains(w.Body.String(), string(claimed)) {
				t.Fatalf("ambiguous answer named the owner's command: %s", w.Body.String())
			}
			if sent != "" && !strings.Contains(w.Body.String(), `"commandID":"`+string(sent)+`"`) {
				t.Fatalf("ambiguous answer did not name the original command: %s", w.Body.String())
			}
			if w.Code != tc.status || commandIDs(w.Body.String()) != tc.body || w.Header().Get("Retry-After") != tc.retry || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d retry=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
			}
		})
	}
}
