package sessionhttp_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/deliverytest"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// An operation middleware that commits the response early leaves no way to
// deliver rotated cookies, so the session must not rotate: the browser keeps
// its current session instead of being signed out.
func TestRefreshEarlyCommitNeverRotatesAnUndeliverableSession(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		f := newFixture(t, session.CredentialCookie)
		lookup, _ := session.NewDigestKey(1, make([]byte, 32))
		csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
		originalCSRF, _ := session.NewCSRFToken()
		cookie, _ := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteLaxMode})
		spec, _ := f.observation.Session.Bindings()
		csrfState, _ := originalCSRF.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
		f.observation.Session, _ = session.NewSessionWithCSRF(spec, csrfState)
		calls := 0
		executor := refreshExecution(func(_ context.Context, input session.RotationRequest) (session.RotationExecution, error) {
			calls++
			command, _ := input.Command()
			rotation, _ := command.Rotation()
			next, _ := rotation.Successor.Bindings()
			receipt := identity.CommandResult{Binding: rotation.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "refresh-audit",
				Feature: &identity.FeatureReceipt{Operation: session.RotateOperation(), BeforeVersion: spec.Version, AfterVersion: next.Version}}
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
		handler, err = identityhttp.WithOperationMiddleware(handler, deliverytest.EarlyWrite("identity/session", write))
		if err != nil {
			t.Fatal(err)
		}
		r := request(f, true)
		r.Method, r.URL.Path = http.MethodPost, "/v1/session/refresh"
		r.RequestURI = r.URL.Path
		body := `{"expectedVersion":1}`
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		wire, _ := originalCSRF.Reveal()
		r.Header.Set("X-CSRF-Token", wire)
		w := deliverytest.NewRecorder()
		handler.ServeHTTP(w, r)
		// 200 proves the request passed admission and the early write
		// committed, so the guard, not a refusal, kept the rotation out.
		if w.Result().StatusCode != http.StatusOK || calls != 0 || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), `"committed"`) {
			t.Fatal(write, "an early commit still rotated the session or claimed it", calls, w.Result().StatusCode, w.Body.String())
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
	}
}

// An operation middleware that commits the response early leaves no way to
// deliver the flow cookie, so no flow may be issued and the body must not
// claim one.
func TestPreAuthEarlyCommitNeverIssuesAnUndeliverableFlow(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		c, owner, executor := preAuthHTTPFixture(t)
		h, err := sessionhttp.NewPreAuthHandlerWithMiddleware(c, deliverytest.EarlyWrite("identity/session", write))
		if err != nil {
			t.Fatal(err)
		}
		w := deliverytest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
		// 200 proves the request passed admission and the early write
		// committed, so the guard, not a refusal, kept the issuance out.
		if w.Result().StatusCode != http.StatusOK || owner.prepares.Load() != 0 || executor.calls.Load() != 0 || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), `"issued":true`) {
			t.Fatal(write, "an early commit still issued a flow or claimed one", w.Result().StatusCode, owner.prepares.Load(), executor.calls.Load(), w.Body.String())
		}
		if err := deliverytest.Redirected(w.ResponseRecorder); err != nil {
			t.Fatal(write, err)
		}
	}
}
