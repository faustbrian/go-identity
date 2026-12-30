package sessionhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// anonymizeAdmitting drives admission the way a row selects, then returns
// the ordinary native result. It builds that result before admitting, so it
// models an owner that ignores the admit-before-work ordering; the handler
// must still refuse on the admission failure.
type anonymizeAdmitting struct {
	*anonymizeNative
	admit func(context.Context, func(context.Context, identity.UserID) error) error
}

func (n anonymizeAdmitting) AnonymizeUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserAnonymizeInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	n.admissions = 0
	result, err := n.anonymizeNative.AnonymizeUserWithAdmission(ctx, input, admit)
	if admitErr := n.admit(ctx, admit); admitErr != nil {
		return identity.CommandResult{}, admitErr
	}
	return result, err
}

type cancellingAnonymizeRate struct {
	*anonymizeRate
	cancel func()
}

func (r cancellingAnonymizeRate) AdmitUserAnonymize(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	retry, err := r.anonymizeRate.AdmitUserAnonymize(ctx, facts, actor)
	r.cancel()
	return retry, err
}

func TestAdminUserAnonymizeRefusesEachStage(t *testing.T) {
	const none = `{"commitOutcome":"none","error":"`
	for _, tc := range []struct {
		name   string
		body   string
		setup  func(*sessionhttp.AdminUserAnonymizeConfig, *anonymizeNative, *anonymizeRate, context.CancelFunc)
		mutate func(*http.Request)
		status int
		code   string
		allow  string
		owner  int
	}{
		{"other path", anonymizeBody, nil, func(r *http.Request) { r.URL.Path = "/v1/user/anonymise" }, 404, "not_found", "", 0},
		{"other method", anonymizeBody, nil, func(r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", http.MethodPost, 0},
		{"aliased retry key header", anonymizeBody, nil, func(r *http.Request) {
			r.Header["Idempotency_Key"] = r.Header.Values("Idempotency-Key")
		}, 400, "invalid_request", "", 0},
		{"aliased synchronizer header", anonymizeBody, nil, func(r *http.Request) { r.Header.Set("CSRF-Token", "unused") }, 400, "invalid_request", "", 0},
		{"retry key cookie", anonymizeBody, nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "Idempotency-Key", Value: "x"}) }, 400, "invalid_request", "", 0},
		{"session cookie in another case", anonymizeBody, nil, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__host-identity_session", Value: "x"})
		}, 400, "invalid_request", "", 0},
		{"foreign host", anonymizeBody, nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", "", 0},
		{"empty password", `{"userID":"target-user","reason":"retention-expired","password":""}`, nil, nil, 400, "invalid_request", "", 0},
		{"password without device", `{"userID":"target-user","reason":"retention-expired","password":"SYNTHETIC-CANDIDATE"}`, nil, nil, 400, "invalid_request", "", 0},
		{"password with a forged device", `{"userID":"target-user","reason":"retention-expired","password":"SYNTHETIC-CANDIDATE"}`, nil, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_device", Value: strings.Repeat("A", 43)})
		}, 400, "invalid_request", "", 0},
		{"admission without a deadline", anonymizeBody, func(c *sessionhttp.AdminUserAnonymizeConfig, n *anonymizeNative, _ *anonymizeRate, _ context.CancelFunc) {
			c.Native = anonymizeAdmitting{anonymizeNative: n, admit: func(_ context.Context, admit func(context.Context, identity.UserID) error) error {
				return admit(context.Background(), n.actor)
			}}
		}, nil, 503, "unavailable", "", 1},
		{"cancelled during subject admission", anonymizeBody, func(c *sessionhttp.AdminUserAnonymizeConfig, _ *anonymizeNative, r *anonymizeRate, cancel context.CancelFunc) {
			c.Rate = cancellingAnonymizeRate{anonymizeRate: r, cancel: cancel}
		}, nil, 503, "unavailable", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := anonymizeFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.setup != nil {
				tc.setup(&c, n, rate, cancel)
			}
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			h := featureHandler(t, f, err)
			r := anonymizeRequest(tc.body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r.WithContext(ctx))
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != none+tc.code+`"}` || w.Header().Get("Allow") != tc.allow || n.calls != tc.owner || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d allow=%q owner=%d body=%s", w.Code, w.Header().Get("Allow"), n.calls, w.Body.String())
			}
		})
	}
}

// reachedDeadline is a bounded context whose deadline instant has already
// passed while its expiry is not yet delivered: Err is nil and Done is not
// closed, the moment between a deadline and the runtime noticing it. It
// makes "the admitted deadline has passed" hold without waiting on a clock.
type reachedDeadline struct {
	context.Context
	at time.Time
}

func (c reachedDeadline) Deadline() (time.Time, bool) { return c.at, true }
func (reachedDeadline) Done() <-chan struct{}         { return nil }
func (reachedDeadline) Err() error                    { return nil }

// anonymizeAfterDeadline admits under a bounded context and returns an
// unbound result with err. When reached is set, that context's deadline has
// already passed, so the owner's answer arrives after the admitted window.
type anonymizeAfterDeadline struct {
	*anonymizeNative
	reached bool
	err     error
}

func (n anonymizeAfterDeadline) AnonymizeUserWithAdmission(ctx context.Context, _ sessionhttp.AdminUserAnonymizeInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	n.calls++
	bounded := ctx
	if n.reached {
		bounded = reachedDeadline{Context: ctx, at: time.Now().Add(-time.Nanosecond)}
	}
	if err := admit(bounded, n.actor); err != nil {
		return identity.CommandResult{}, err
	}
	return identity.CommandResult{}, n.err
}

// After the admitted deadline, an answer the owner cannot back is unknown,
// never a definite refusal: the owner may have committed. Within the window
// the same typed refusal is a definite 403 with nothing committed.
func TestAdminUserAnonymizeUnboundAnswerAfterAdmittedDeadlineIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reached bool
		err     error
		status  int
		body    string
	}{
		{"typed refusal after the deadline", true, identity.ForbiddenError{}, 503, `{"commitOutcome":"unknown","error":"unavailable"}`},
		{"no answer after the deadline", true, nil, 503, `{"commitOutcome":"unknown","error":"unavailable"}`},
		{"typed refusal within the window", false, identity.ForbiddenError{}, 403, `{"commitOutcome":"none","error":"denied"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, c := anonymizeFixture(t)
			c.Native = anonymizeAfterDeadline{anonymizeNative: n, reached: tc.reached, err: tc.err}
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			h := featureHandler(t, f, err)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, anonymizeRequest(anonymizeBody).WithContext(t.Context()))
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || n.calls != 1 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d owner=%d body=%s", w.Code, n.calls, w.Body.String())
			}
		})
	}
}
