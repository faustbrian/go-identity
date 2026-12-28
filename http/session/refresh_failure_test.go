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
)

// A refresh that the native rotation does not commit delivers no credential:
// a conflict is 409 conflict, an in-progress attempt 409 in_progress with its
// retry hint rounded up to whole seconds, and a not-committed rotation 503
// unavailable, each keeping the original command for recovery.
func TestCookieRefreshMapsEveryUncommittedRotation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome identity.CommitOutcome
		err     func(identity.CommandID) error
		retry   time.Duration
		status  int
		code    string
		commit  string
		after   string
	}{
		{"conflict", identity.CommitOutcomeConflict, func(id identity.CommandID) error { return identity.ConflictError{CommandID: id} }, 0, 409, "conflict", "conflict", ""},
		{"in progress", identity.CommitOutcomeInProgress, func(id identity.CommandID) error { return identity.InProgressError{CommandID: id} }, 1500 * time.Millisecond, 409, "in_progress", "in_progress", "2"},
		{"not committed", identity.CommitOutcomeNotCommitted, func(id identity.CommandID) error { return identity.NotCommittedError{CommandID: id} }, 0, 503, "unavailable", "not_committed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			lookup, _ := session.NewDigestKey(1, make([]byte, 32))
			csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
			originalCSRF, _ := session.NewCSRFToken()
			cookie, _ := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteLaxMode})
			spec, _ := f.observation.Session.Bindings()
			csrfState, _ := originalCSRF.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
			f.observation.Session, _ = session.NewSessionWithCSRF(spec, csrfState)
			calls := 0
			var command identity.CommandID
			executor := refreshExecution(func(_ context.Context, input session.RotationRequest) (session.RotationExecution, error) {
				calls++
				rotationCommand, _ := input.Command()
				rotation, _ := rotationCommand.Rotation()
				command = rotation.Binding.CommandID
				receipt := identity.CommandResult{Binding: rotation.Binding, Outcome: tc.outcome, RetryAfter: tc.retry, Feature: &identity.FeatureReceipt{Operation: session.RotateOperation()}}
				return session.RotationExecution{Receipt: receipt}, tc.err(command)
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
			r := request(f, true)
			r.Method, r.URL.Path = http.MethodPost, "/v1/session/refresh"
			r.RequestURI = r.URL.Path
			body := `{"expectedVersion":1}`
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "https://tenant.example")
			wire, _ := originalCSRF.Reveal()
			r.Header.Set("X-CSRF-Token", wire)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			var got struct {
				CommitOutcome string             `json:"commitOutcome"`
				CommandID     identity.CommandID `json:"commandID"`
				Error         string             `json:"error"`
			}
			if json.Unmarshal(w.Body.Bytes(), &got) != nil || w.Code != tc.status || got.Error != tc.code || got.CommitOutcome != tc.commit ||
				got.CommandID != command || command == "" || calls != 1 || len(w.Result().Cookies()) != 0 || w.Header().Get("Retry-After") != tc.after {
				t.Fatalf("status=%d calls=%d retry=%q body=%s", w.Code, calls, w.Header().Get("Retry-After"), w.Body.String())
			}
		})
	}
}
