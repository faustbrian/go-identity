package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// labelScript lets a row drive the owner's admission and answer.
type labelScript struct {
	*m38LabelOwner
	admit func(context.Context, func(context.Context, identity.UserID) error) error
	err   error
}

func (s labelScript) UpdateCookieLabel(ctx context.Context, in sessionhttp.CookieLabelUpdateRequest, admit func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error) {
	s.calls++
	if s.admit != nil {
		if err := s.admit(ctx, admit); err != nil {
			return session.CookieUpdateResult{}, err
		}
	}
	return session.CookieUpdateResult{}, s.err
}

const labelBody = `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Laptop"}`

// Every label update refusal answers its exact status without delivering a
// cookie, a synchronizer or a commit.
func TestCookieLabelUpdateRefusesEachStage(t *testing.T) {
	admitAs := func(user identity.UserID) func(context.Context, func(context.Context, identity.UserID) error) error {
		return func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
			return admit(ctx, user)
		}
	}
	for _, tc := range []struct {
		name   string
		body   string
		script func(*labelScript, *sessionhttp.CookieLabelUpdateConfig)
		mutate func(*http.Request)
		status int
		want   string
		allow  string
		owner  int
	}{
		{"other path", labelBody, nil, func(r *http.Request) { r.URL.Path = "/v1/session/updates" }, 404, `{"error":"not_found"}`, "", 0},
		{"other method", labelBody, nil, func(r *http.Request) { r.Method = http.MethodPut }, 405, `{"error":"method_not_allowed"}`, http.MethodPost, 0},
		{"short retry key", labelBody, nil, func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") }, 400, `{"error":"invalid_request"}`, "", 0},
		{"foreign host", labelBody, nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, `{"error":"misdirected_request"}`, "", 0},
		{"foreign origin", labelBody, nil, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403, `{"error":"origin_denied"}`, "", 0},
		{"no session cookie", labelBody, nil, func(r *http.Request) { r.Header.Del("Cookie") }, 401, `{"error":"unauthenticated"}`, "", 0},
		{"retry key cookie", labelBody, nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "Idempotency_Key", Value: "x"}) }, 400, `{"error":"invalid_request"}`, "", 0},
		{"malformed session cookie", labelBody, nil, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"error":"invalid_request"}`, "", 0},
		{"unknown field", `{"sessionID":"session-a","expectedVersion":1,"tenantID":"t"}`, nil, nil, 400, `{"error":"invalid_request"}`, "", 0},
		{"maximum version", `{"sessionID":"session-a","expectedVersion":18446744073709551615}`, nil, nil, 400, `{"error":"invalid_request"}`, "", 0},
		{"null label", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":null}`, nil, nil, 400, `{"error":"invalid_request"}`, "", 0},
		{"control in label", `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"a\u0007b"}`, nil, nil, 400, `{"error":"invalid_request"}`, "", 0},
		{"admission for a malformed session", labelBody, func(s *labelScript, _ *sessionhttp.CookieLabelUpdateConfig) { s.admit = admitAs("bad session") }, nil, 503, `{"error":"unavailable"}`, "", 1},
		{"admission without a deadline", labelBody, func(s *labelScript, _ *sessionhttp.CookieLabelUpdateConfig) {
			s.admit = func(_ context.Context, admit func(context.Context, identity.UserID) error) error {
				return admit(context.Background(), "user-a")
			}
		}, nil, 503, `{"error":"unavailable"}`, "", 1},
		{"owner conflict", labelBody, func(s *labelScript, _ *sessionhttp.CookieLabelUpdateConfig) {
			s.admit, s.err = admitAs("user-a"), identity.ConflictError{}
		}, nil, 409, `{"error":"conflict"}`, "", 1},
		{"owner unknown outcome", labelBody, func(s *labelScript, _ *sessionhttp.CookieLabelUpdateConfig) {
			s.admit, s.err = admitAs("user-a"), identity.UnknownCommitError{CommandID: adminStatusCommand}
		}, nil, 503, `{"commitOutcome":"unknown","error":"unavailable"}`, "", 1},
		{"owner unavailable", labelBody, func(s *labelScript, _ *sessionhttp.CookieLabelUpdateConfig) {
			s.admit, s.err = admitAs("user-a"), errors.New("private owner diagnostic")
		}, nil, 503, `{"error":"unavailable"}`, "", 1},
		{"owner never admitted", labelBody, func(*labelScript, *sessionhttp.CookieLabelUpdateConfig) {}, nil, 503, `{"error":"unavailable"}`, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, owner, c, proof := m38LabelConfig(t)
			script := &labelScript{m38LabelOwner: owner}
			if tc.script != nil {
				tc.script(script, &c)
				c.Native = script
			}
			r := m38LabelRequest(f, proof, tc.body)
			r = r.WithContext(t.Context())
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			m38LabelHandler(t, c).ServeHTTP(w, r)
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.want || w.Header().Get("Allow") != tc.allow || owner.calls != tc.owner ||
				len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("status=%d allow=%q owner=%d body=%s", w.Code, w.Header().Get("Allow"), owner.calls, w.Body.String())
			}
		})
	}
}

func TestCookieLabelUpdateLimiterFailures(t *testing.T) {
	f, owner, c, proof := m38LabelConfig(t)
	c.Native = &labelScript{m38LabelOwner: owner, admit: func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
		return admit(ctx, "user-a")
	}}
	h := m38LabelHandler(t, c)
	c.Rate.Close()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, m38LabelRequest(f, proof, labelBody).WithContext(t.Context()))
	if w.Code != http.StatusServiceUnavailable || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"unavailable"}` || owner.calls != 1 {
		t.Fatalf("closed limiter: status=%d body=%s", w.Code, w.Body.String())
	}
}
