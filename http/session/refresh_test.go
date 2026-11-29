package sessionhttp_test

import (
	"context"
	"encoding/json"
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
	"github.com/felixge/httpsnoop"
)

type refreshExecution func(context.Context, session.RotationRequest) (session.RotationExecution, error)

func (f refreshExecution) ExecuteRotation(ctx context.Context, r session.RotationRequest) (session.RotationExecution, error) {
	return f(ctx, r)
}

func (refreshExecution) RecoverRotation(context.Context, session.RotationRequest) (session.RotationExecution, error) {
	panic("HTTP refresh must not recover or rerun the operation")
}

func TestCookieRefreshRequiresCurrentScopeAndRevealsOnlyNewCommit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		body          string
		status        int
		execute       bool
		unknown       bool
		deferred      bool
		panicClock    bool
		rewriteStatus bool
		change        func(*http.Request)
	}{
		{name: "committed", status: http.StatusOK, execute: true},
		{name: "unknown", status: http.StatusServiceUnavailable, execute: true, unknown: true},
		{name: "clock failure after commit", status: http.StatusServiceUnavailable, execute: true, panicClock: true},
		{name: "middleware rejects committed operation", status: http.StatusForbidden, execute: true, rewriteStatus: true},
		{name: "stale version", body: `{"expectedVersion":2}`, status: http.StatusConflict},
		{name: "deferred", status: http.StatusConflict, deferred: true},
		{name: "wrong origin", status: http.StatusForbidden, change: func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.example") }},
		{name: "different bound CSRF", status: http.StatusForbidden, change: func(r *http.Request) {
			token, _ := session.NewCSRFToken()
			wire, _ := token.Reveal()
			r.Header.Set("X-CSRF-Token", wire)
		}},
		{name: "bearer does not fall back", status: http.StatusBadRequest, change: func(r *http.Request) { r.Header.Set("Authorization", "Bearer not-the-cookie") }},
		{name: "client key forbidden", status: http.StatusBadRequest, change: func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-accepted") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			lookup, _ := session.NewDigestKey(1, make([]byte, 32))
			csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
			originalCSRF, _ := session.NewCSRFToken()
			cookie, _ := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteLaxMode})
			spec, _ := f.observation.Session.Bindings()
			if tc.deferred {
				spec.LastActivityAt = f.config.Now()
			}
			csrfState, _ := originalCSRF.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
			f.observation.Session, _ = session.NewSessionWithCSRF(spec, csrfState)
			before := originalGet(t, f)
			calls := 0
			if tc.panicClock {
				now := f.config.Now()
				f.config.Now = func() time.Time {
					if calls != 0 {
						panic("test clock unavailable after commit")
					}
					return now
				}
			}
			executor := refreshExecution(func(_ context.Context, input session.RotationRequest) (session.RotationExecution, error) {
				calls++
				if input.Transport() != session.CredentialCookie || !input.ValidUntil().Equal(before.ValidUntil()) {
					t.Fatal("original native admission was lost")
				}
				command, _ := input.Command()
				rotation, _ := command.Rotation()
				next, _ := rotation.Successor.Bindings()
				if next.Version != spec.Version+1 || next.SessionID != spec.SessionID || next.FamilyID != spec.FamilyID || next.Remember != spec.Remember || next.Authentication != spec.Authentication || !next.IssuedAt.Equal(spec.IssuedAt) {
					t.Fatal("successor changed original session lifetime or identity")
				}
				receipt := identity.CommandResult{Binding: rotation.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "refresh-audit",
					Feature: &identity.FeatureReceipt{Operation: session.RotateOperation(), BeforeVersion: spec.Version, AfterVersion: next.Version}}
				if tc.unknown {
					receipt.Outcome, receipt.AuditEventID = identity.CommitOutcomeUnknown, ""
					receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 0, 0
					return session.RotationExecution{Receipt: receipt}, identity.UnknownCommitError{CommandID: rotation.Binding.CommandID}
				}
				return session.RotationExecution{Receipt: receipt, Session: rotation.Successor}, nil
			})
			handler, err := sessionhttp.NewRefreshHandler(sessionhttp.RefreshConfig{
				GetConfig: f.config, Executor: executor,
				Rotation: session.RotationConfig{PolicyID: "session-self", PolicyVersion: 1, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: f.config.Cookie},
				CSRFKey:  csrfKey, CSRFKeys: []session.CSRFKey{csrfKey}, CSRFCookie: cookie,
				TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.rewriteStatus {
				hook := logoutMiddleware(identityhttp.MiddlewareBeforeHandler, func(w http.ResponseWriter, r *http.Request, next http.Handler) {
					next.ServeHTTP(httpsnoop.Wrap(w, httpsnoop.Hooks{WriteHeader: func(write httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
						return func(status int) {
							if status == http.StatusOK {
								status = http.StatusForbidden
							}
							write(status)
						}
					}}), r)
				})
				handler, err = identityhttp.WithOperationMiddleware(handler, []identityhttp.MiddlewareDescriptor{hook})
				if err != nil {
					t.Fatal(err)
				}
			}
			r := request(f, true)
			r.Method, r.URL.Path = http.MethodPost, "/v1/session/refresh"
			r.RequestURI = r.URL.Path
			body := tc.body
			if body == "" {
				body = `{"expectedVersion":1}`
			}
			r.Body = io.NopCloser(strings.NewReader(body))
			r.ContentLength = int64(len(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "https://tenant.example")
			wire, _ := originalCSRF.Reveal()
			r.Header.Set("X-CSRF-Token", wire)
			if tc.change != nil {
				tc.change(r)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status || (calls == 1) != tc.execute || calls > 1 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d executions=%d body=%s", w.Code, calls, w.Body)
			}
			var decoded struct {
				CommitOutcome string
				CommandID     identity.CommandID
			}
			if json.Unmarshal(w.Body.Bytes(), &decoded) != nil {
				t.Fatal("missing safe JSON result")
			}
			cookies := w.Result().Cookies()
			if tc.status != http.StatusOK {
				if len(cookies) != 0 || tc.unknown && (decoded.CommitOutcome != "unknown" || decoded.CommandID == "") {
					t.Fatal("denial/unknown changed transport or lost recovery identity")
				}
				if tc.panicClock && (decoded.CommitOutcome != "committed" || decoded.CommandID == "") {
					t.Fatal("postcommit failure lost the known outcome and original recovery identity")
				}
				return
			}
			if len(cookies) != 2 || cookies[0].Name != "__Host-identity_session" || cookies[1].Name != "__Host-identity_csrf" ||
				!cookies[0].HttpOnly || cookies[1].HttpOnly || !cookies[0].Secure || !cookies[1].Secure ||
				cookies[0].Value == f.wire || cookies[1].Value == wire || strings.Contains(w.Body.String(), cookies[0].Value) || strings.Contains(w.Body.String(), cookies[1].Value) {
				t.Fatal("wrong owner cookie delivery or disclosed successor")
			}
		})
	}
}

func TestCookieRefreshExposesOnlyCurrentVersionToAuthenticatedGetter(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	handler, err := sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	got := httptest.NewRecorder()
	handler.ServeHTTP(got, request(f, true))
	absent := httptest.NewRecorder()
	handler.ServeHTTP(absent, request(f, false))
	if got.Code != http.StatusOK || got.Header().Get("X-Session-Version") != "1" || absent.Code != http.StatusOK ||
		absent.Header().Get("X-Session-Version") != "" {
		t.Fatal("refresh precondition is missing or leaked to an unauthenticated read")
	}
}
