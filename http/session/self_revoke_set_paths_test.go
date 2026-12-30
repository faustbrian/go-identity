package sessionhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// revokeSetScript lets a row choose the limiter answers and how the owner
// drives admission and reports its outcome.
type revokeSetScript struct {
	ipCalls, subjectCalls, ownerCalls int
	ip, subject                       identityhttp.AuthRateResult
	ipErr, subjectErr                 error
	admit                             func(context.Context, func(context.Context, identity.UserID) error) error
	result                            func(sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error)
	sent, claimed                     identity.CommandID
}

func (*revokeSetScript) Configured() bool { return true }

func (s *revokeSetScript) AdmitInspectionIP(context.Context, identityhttp.NetworkFacts, string) (identityhttp.AuthRateResult, error) {
	s.ipCalls++
	return s.ip, s.ipErr
}

func (s *revokeSetScript) AdmitSessionRevokeSetSubject(context.Context, identityhttp.NetworkFacts, identity.UserID, string) (identityhttp.AuthRateResult, error) {
	s.subjectCalls++
	return s.subject, s.subjectErr
}

func (s *revokeSetScript) RevokeSetWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeSetInput, admit func(context.Context, identity.UserID) error) (session.RevokeSetResult, error) {
	s.ownerCalls++
	if err := s.admit(ctx, admit); err != nil {
		return session.RevokeSetResult{}, err
	}
	return s.result(in)
}

func newRevokeSetScript() *revokeSetScript {
	return &revokeSetScript{
		ip: identityhttp.AuthRateResult{Allowed: true}, subject: identityhttp.AuthRateResult{Allowed: true},
		admit: func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
			return admit(ctx, "user-a")
		},
		result: func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
			return revokeSetOutcome(in, identity.CommitOutcomeCommitted), nil
		},
	}
}

func revokeSetOutcome(in sessionhttp.SelfRevokeSetInput, outcome identity.CommitOutcome) session.RevokeSetResult {
	return session.RevokeSetResult{CommandID: in.CommandID, CommitOutcome: outcome, RevokedCount: 2, SubjectVersion: 1, SessionVersion: 2, CurrentSessionRevoked: in.IncludeCurrent,
		Recovery: identity.RecoveryQuery{CommandID: in.CommandID, TenantID: in.TenantID, UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: in.OperationID, RecordID: in.CurrentSessionID}}
}

func revokeSetConfig(t *testing.T, s *revokeSetScript) sessionhttp.SelfRevokeSetConfig {
	t.Helper()
	_, _, c := adminStatusFixture(t)
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: c.OriginalCookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	return sessionhttp.SelfRevokeSetConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: cookie, Native: s, Rate: s, MaximumDuration: c.MaximumDuration}
}

func revokeSetHandler(t *testing.T, c sessionhttp.SelfRevokeSetConfig, all bool) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewSelfRevokeOtherOperation(c)
	if all {
		op, err = sessionhttp.NewSelfRevokeAllOperation(c)
	}
	return descriptorHandler(t, op, err)
}

// commandIDs replaces the per-request command ID so bodies compare exactly.
func commandIDs(body string) string {
	return strings.TrimSuffix(selfRevokeCommandID.ReplaceAllString(body, `"commandID":"ID"`), "\n")
}

const revokeSetRecovery = `"recovery":{"commandID":"ID","tenantID":"tenant-a","userID":"user-a","actorID":"user-a","actorKind":"user","operationID":"identity.session.revoke-other","recordID":"session-a"}`

func TestSelfRevokeSetAnswersEachLimiterAdmissionAndOutcome(t *testing.T) {
	foreign := func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
		_ = admit(ctx, "bad subject")
		return nil
	}
	for _, tc := range []struct {
		name           string
		script         func(*revokeSetScript)
		status         int
		body, retry    string
		owner, subject int
	}{
		{"address limited", func(s *revokeSetScript) {
			s.ip, s.ipErr = identityhttp.AuthRateResult{RetryAfter: 1500 * time.Millisecond}, identityhttp.ErrRateLimited
		}, 429, `{"commitOutcome":"none","error":"rate_limited"}`, "2", 0, 0},
		{"address limiter unavailable", func(s *revokeSetScript) {
			s.ip, s.ipErr = identityhttp.AuthRateResult{}, errors.New("private limiter diagnostic")
		}, 503, `{"commitOutcome":"none","error":"unavailable"}`, "", 0, 0},
		{"address debit not allowed", func(s *revokeSetScript) { s.ip = identityhttp.AuthRateResult{} }, 503, `{"commitOutcome":"none","error":"unavailable"}`, "", 0, 0},
		{"admission with a foreign subject", func(s *revokeSetScript) {
			s.admit = foreign
			s.result = func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				return session.RevokeSetResult{}, nil
			}
		}, 503, `{"commitOutcome":"none","error":"unavailable"}`, "", 1, 0},
		{"subject debit not allowed", func(s *revokeSetScript) { s.subject = identityhttp.AuthRateResult{} }, 503, `{"commitOutcome":"none","error":"unavailable"}`, "", 1, 1},
		{"owner conflict error", func(s *revokeSetScript) {
			s.result = func(sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				return session.RevokeSetResult{}, identity.ConflictError{}
			}
		}, 409, `{"commitOutcome":"none","error":"conflict"}`, "", 1, 1},
		{"conflicting outcome", func(s *revokeSetScript) {
			s.result = func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				return revokeSetOutcome(in, identity.CommitOutcomeConflict), nil
			}
		}, 409, `{"commandID":"ID","commitOutcome":"conflict",` + revokeSetRecovery + `,"error":"conflict"}`, "", 1, 1},
		{"outcome in progress", func(s *revokeSetScript) {
			s.result = func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				out := revokeSetOutcome(in, identity.CommitOutcomeInProgress)
				out.RetryAfter = 2500 * time.Millisecond
				return out, nil
			}
		}, 409, `{"commandID":"ID","commitOutcome":"in_progress",` + revokeSetRecovery + `,"error":"in_progress"}`, "3", 1, 1},
		{"not committed without error", func(s *revokeSetScript) {
			s.result = func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				return revokeSetOutcome(in, identity.CommitOutcomeNotCommitted), nil
			}
		}, 503, `{"commandID":"ID","commitOutcome":"not_committed",` + revokeSetRecovery + `,"error":"unavailable"}`, "", 1, 1},
		// An answer that names a command but not the original may still have
		// committed it, so it never reads as nothing having happened.
		{"recovery for another tenant", func(s *revokeSetScript) {
			s.result = func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				out := revokeSetOutcome(in, identity.CommitOutcomeCommitted)
				out.Recovery.TenantID = "tenant-b"
				return out, nil
			}
		}, 503, `{"commandID":"ID","commitOutcome":"unknown","error":"unavailable"}`, "", 1, 1},
		{"another command", func(s *revokeSetScript) {
			s.result = func(in sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				out := revokeSetOutcome(in, identity.CommitOutcomeCommitted)
				other, err := identity.NewCommandID()
				if err != nil {
					return session.RevokeSetResult{}, err
				}
				out.CommandID, out.Recovery.CommandID = other, other
				s.claimed, s.sent = other, in.CommandID
				return out, nil
			}
		}, 503, `{"commandID":"ID","commitOutcome":"unknown","error":"unavailable"}`, "", 1, 1},
		{"freshness required", func(s *revokeSetScript) {
			s.result = func(sessionhttp.SelfRevokeSetInput) (session.RevokeSetResult, error) {
				return session.RevokeSetResult{}, session.ErrFreshnessRequired
			}
		}, 403, `{"commitOutcome":"none","error":"denied"}`, "", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRevokeSetScript()
			tc.script(s)
			w := httptest.NewRecorder()
			revokeSetHandler(t, revokeSetConfig(t, s), false).ServeHTTP(w, selfRevokeSetRequest(false, false))
			if s.claimed != "" && (strings.Contains(w.Body.String(), string(s.claimed)) || !strings.Contains(w.Body.String(), `"commandID":"`+string(s.sent)+`"`)) {
				t.Fatalf("ambiguous answer did not name only the original command: %s", w.Body.String())
			}
			if w.Code != tc.status || commandIDs(w.Body.String()) != tc.body || w.Header().Get("Retry-After") != tc.retry || s.ipCalls != 1 || s.ownerCalls != tc.owner || s.subjectCalls != tc.subject || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d retry=%q ip=%d owner=%d subject=%d body=%s", w.Code, w.Header().Get("Retry-After"), s.ipCalls, s.ownerCalls, s.subjectCalls, w.Body.String())
			}
		})
	}
}

func TestSelfRevokeSetRefusesRouteAndBodyShape(t *testing.T) {
	for _, tc := range []struct {
		name   string
		all    bool
		mutate func(*http.Request)
		body   string
		status int
		code   string
	}{
		{"other path", false, func(r *http.Request) { r.URL.Path = "/v1/session/revoke-others" }, "", 404, "not_found"},
		{"other method", false, func(r *http.Request) { r.Method = http.MethodPut }, "", 405, "method_not_allowed"},
		{"foreign host", false, func(r *http.Request) { r.Host = "foreign.example" }, "", 421, "misdirected_request"},
		{"malformed session token", false, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, "", 400, "invalid_request"},
		{"missing current session", false, nil, `{"currentSessionID":""}`, 400, "invalid_request"},
		{"extra field", false, nil, `{"currentSessionID":"session-a","includeCurrent":false}`, 400, "invalid_request"},
		{"all without version", true, nil, `{"currentSessionID":"session-a","includeCurrent":false}`, 400, "invalid_request"},
		{"zero version", true, nil, `{"currentSessionID":"session-a","includeCurrent":false,"expectedSubjectVersion":"0"}`, 400, "invalid_request"},
		{"padded version", true, nil, `{"currentSessionID":"session-a","includeCurrent":false,"expectedSubjectVersion":"01"}`, 400, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRevokeSetScript()
			r := selfRevokeSetRequest(tc.all, false)
			if tc.body != "" {
				r.Body, r.ContentLength = io.NopCloser(strings.NewReader(tc.body)), int64(len(tc.body))
			}
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			revokeSetHandler(t, revokeSetConfig(t, s), tc.all).ServeHTTP(w, r)
			want := `{"commitOutcome":"none","error":"` + tc.code + `"}`
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != want || s.ipCalls != 0 || s.ownerCalls != 0 {
				t.Fatalf("status=%d ip=%d owner=%d body=%s", w.Code, s.ipCalls, s.ownerCalls, w.Body.String())
			}
			if tc.status == 405 && w.Header().Get("Allow") != http.MethodPost {
				t.Fatal("method refusal named no allowed method")
			}
		})
	}
}

// Revoking the current session also deletes its configured synchronizer
// cookie; a synchronizer that names another credential is refused at build.
func TestSelfRevokeAllDeletesConfiguredSynchronizerCookie(t *testing.T) {
	s := newRevokeSetScript()
	c := revokeSetConfig(t, s)
	csrf, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	c.CSRFCookie = &csrf
	w := httptest.NewRecorder()
	revokeSetHandler(t, c, true).ServeHTTP(w, selfRevokeSetRequest(true, true))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || len(cookies) != 2 || cookies[0].Name != "__Host-identity_session" || cookies[1].Name != "__Host-identity_csrf" || cookies[0].MaxAge != -1 || cookies[1].MaxAge != -1 {
		t.Fatalf("status=%d cookies=%v body=%s", w.Code, cookies, w.Body.String())
	}
	for name, cookie := range map[string]string{"session cookie": "__Host-identity_session", "account set cookie": "__Host-identity-account-slot-1", "impersonation cookie": "__Host-identity_impersonation"} {
		t.Run(name, func(t *testing.T) {
			bad, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: cookie, SameSite: http.SameSiteStrictMode})
			if err != nil {
				t.Fatal(err)
			}
			c.CSRFCookie = &bad
			if _, err := sessionhttp.NewSelfRevokeAllOperation(c); err == nil {
				t.Fatal("synchronizer cookie reused a credential name")
			}
		})
	}
}

func TestSelfRevokeSetConstructionRefusesInvalidOwners(t *testing.T) {
	w := httptest.NewRecorder()
	revokeSetHandler(t, revokeSetConfig(t, newRevokeSetScript()), false).ServeHTTP(w, selfRevokeSetRequest(false, false))
	if w.Code != http.StatusOK {
		t.Fatal("unmutated revoke set configuration did not serve", w.Code)
	}
	for name, mutate := range map[string]func(*sessionhttp.SelfRevokeSetConfig){
		"no owner":      func(c *sessionhttp.SelfRevokeSetConfig) { c.Native = nil },
		"no limiter":    func(c *sessionhttp.SelfRevokeSetConfig) { c.Rate = nil },
		"no duration":   func(c *sessionhttp.SelfRevokeSetConfig) { c.MaximumDuration = 0 },
		"long duration": func(c *sessionhttp.SelfRevokeSetConfig) { c.MaximumDuration = time.Minute },
		"no cookie":     func(c *sessionhttp.SelfRevokeSetConfig) { c.Cookie = session.CookiePolicy{} },
		"no tenant": func(c *sessionhttp.SelfRevokeSetConfig) {
			c.Network.TenantHosts = nil
		},
		"insecure trusted origin": func(c *sessionhttp.SelfRevokeSetConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := revokeSetConfig(t, newRevokeSetScript())
			mutate(&c)
			if _, err := sessionhttp.NewSelfRevokeOtherOperation(c); err == nil {
				t.Fatal("invalid revoke set configuration constructed an operation")
			}
		})
	}
}
