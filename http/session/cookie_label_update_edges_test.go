package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const freshLabelBody = `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Work laptop"}`

// limitedShared refuses every admission as over its limit.
type limitedShared struct{ *memory.Store }

func (*limitedShared) Name() string { return "limited-shared" }
func (*limitedShared) AdmitStrict(_ context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{Allowed: false, Limit: r.Policy.Limit(), Reason: ratelimit.ReasonLimited, RetryAfter: 1500 * time.Millisecond, Reset: r.Now.Add(1500 * time.Millisecond)}, ratelimit.ErrRejected
}

func TestCookieLabelUpdateOperationRefusesInvalidConfiguration(t *testing.T) {
	_, _, base, _ := m38LabelConfig(t)
	_, networkErr := identityhttp.NewNetworkResolver(identityhttp.NetworkConfig{})
	for name, tc := range map[string]struct {
		edit func(*sessionhttp.CookieLabelUpdateConfig)
		want error
	}{
		"cookie name": {func(c *sessionhttp.CookieLabelUpdateConfig) { c.OriginalCookieName = "identity_session" }, identityhttp.ErrInvalidInput},
		"network":     {func(c *sessionhttp.CookieLabelUpdateConfig) { c.Network = identityhttp.NetworkConfig{} }, networkErr},
		"trusted origin": {func(c *sessionhttp.CookieLabelUpdateConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"https://TENANT.example"}
		}, identityhttp.ErrInvalidInput},
	} {
		c := base
		tc.edit(&c)
		if op, err := sessionhttp.NewCookieLabelUpdateOperation(c); op.Handler != nil || err == nil || !errors.Is(err, tc.want) && err.Error() != tc.want.Error() {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
}

// panickingLabelOwner panics inside the native call.
type panickingLabelOwner struct{ calls int }

func (o *panickingLabelOwner) UpdateCookieLabel(context.Context, sessionhttp.CookieLabelUpdateRequest, func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error) {
	o.calls++
	panic("private owner panic")
}

func TestCookieLabelUpdateRefusalsOutsideTheOwnerResult(t *testing.T) {
	t.Run("owner panic", func(t *testing.T) {
		f, _, c, proof := m38LabelConfig(t)
		owner := &panickingLabelOwner{}
		c.Native = owner
		w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, freshLabelBody))
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || owner.calls != 1 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
	})
	t.Run("rate limited", func(t *testing.T) {
		f, owner, c, proof := m38LabelConfig(t)
		store, err := memory.New(memory.Options{MaxKeys: 16, Shards: 1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: &limitedShared{store}, Namespace: "label-limited", Now: c.Now, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }, MaximumDuration: time.Second, EmergencyMaximumKeys: 16})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rate.Close() })
		c.Rate = rate
		w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, freshLabelBody))
		if w.Code != http.StatusTooManyRequests || w.Body.String() != `{"error":"rate_limited"}`+"\n" || w.Header().Get("Retry-After") != "2" || owner.calls != 1 {
			t.Fatalf("status=%d retry=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body)
		}
	})
	t.Run("idempotency cookie", func(t *testing.T) {
		f, owner, c, proof := m38LabelConfig(t)
		r := m38LabelRequest(f, proof, freshLabelBody)
		r.AddCookie(&http.Cookie{Name: "Idem_Potency-Key", Value: "alternative"})
		w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), r)
		if w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"invalid_request"}`+"\n" || owner.calls != 0 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
	})
	t.Run("cancelled while reading the body", func(t *testing.T) {
		f, owner, c, proof := m38LabelConfig(t)
		ctx, cancel := context.WithCancel(t.Context())
		r := m38LabelRequest(f, proof, freshLabelBody).WithContext(ctx)
		r.Body = cancellingBody{cancel}
		w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), r)
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || owner.calls != 0 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
	})
	t.Run("cancelled before the owner committed", func(t *testing.T) {
		f, owner, c, proof := m38LabelConfig(t)
		ctx, cancel := context.WithCancel(t.Context())
		owner.err = errors.New("private owner diagnostic")
		c.Native = &labelScript{m38LabelOwner: owner, admit: func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
			cancel()
			return nil
		}}
		w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, freshLabelBody).WithContext(ctx))
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || strings.Contains(w.Body.String(), "diagnostic") {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
	})
}

// A fresh commit is delivered only inside its custody window and with an
// unrevealed synchronizer.
func TestCookieLabelUpdateWithholdsAnExpiredOrRevealedFreshCommit(t *testing.T) {
	for _, name := range []string{"window elapsed", "proof revealed"} {
		t.Run(name, func(t *testing.T) {
			f, owner, c, proof := freshLabelConfig(t)
			base := c.Now
			late := false
			c.Now = func() time.Time {
				if late {
					return base().Add(time.Hour)
				}
				return base()
			}
			owner.edit = func(r *session.CookieUpdateResult) {
				if name == "window elapsed" {
					late = true
					return
				}
				if synchronizer, err := r.Synchronizer(); err == nil {
					_, _ = synchronizer.Reveal()
				}
			}
			w := httptest.NewRecorder()
			m38LabelHandler(t, c).ServeHTTP(w, m38LabelRequest(f, proof, freshLabelBody))
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || w.Header().Get("X-CSRF-Token") != "" || owner.calls != 1 {
				t.Fatalf("status=%d header=%q body=%s", w.Code, w.Header().Get("X-CSRF-Token"), w.Body)
			}
		})
	}
}
