package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

func TestDurableLastLoginMethodConstructionRefusesInvalidPolicy(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.DurableLastLoginMethodConfig){
		"no native":       func(c *sessionhttp.DurableLastLoginMethodConfig) { c.Native = nil },
		"no tenant hosts": func(c *sessionhttp.DurableLastLoginMethodConfig) { c.Network.TenantHosts = nil },
		"plaintext origins": func(c *sessionhttp.DurableLastLoginMethodConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c, _ := durableMethodConfig(t)
			change(&c)
			feature, err := sessionhttp.NewDurableLastLoginMethodFeature(c)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || len(feature.Operations()) != 0 {
				t.Fatalf("err=%v operations=%d", err, len(feature.Operations()))
			}
		})
	}
}

// Each remaining refusal keeps its own status and exact body, and only the
// rows that reach the owner call it.
func TestDurableLastLoginMethodRefusesEachRemainingStage(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		setup        func(*durableMethodOwner, *sessionhttp.DurableLastLoginMethodConfig)
		built        func(*sessionhttp.DurableLastLoginMethodConfig)
		mutate       func(*http.Request)
		status       int
		body, allow  string
		calls        int
	}{
		{"read by POST", "read", nil, nil, func(r *http.Request) { r.Method = http.MethodPost }, 405, `{"error":"method_not_allowed"}`, http.MethodGet, 0},
		{"malformed query", "read", nil, nil, func(r *http.Request) { r.URL.RawQuery = "method=password&&method=passkey" }, 400, `{"error":"invalid_request"}`, "", 0},
		{"unmapped host", "read", nil, nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, `{"error":"misdirected_request"}`, "", 0},
		{"malformed session token", "read", nil, nil, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"error":"invalid_request"}`, "", 0},
		{"limiter closed", "read", nil, func(c *sessionhttp.DurableLastLoginMethodConfig) { c.Rate.Close() }, nil, 503, `{"error":"unavailable"}`, "", 1},
		{"owner panics", "read", func(o *durableMethodOwner, _ *sessionhttp.DurableLastLoginMethodConfig) {
			o.admit = func(context.Context, func(context.Context, identity.UserID) error) error { panic("owner failed") }
		}, nil, nil, 503, `{"error":"unavailable"}`, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, o, c, proof := durableMethodConfig(t)
			if tc.setup != nil {
				tc.setup(o, &c)
			}
			h := durableMethodHandler(t, c, tc.suffix)
			if tc.built != nil {
				tc.built(&c)
			}
			r := durableMethodRequest(f, proof, tc.suffix)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := durableMethodServe(t, f, proof, h, r)
			if w.Code != tc.status || w.Body.String() != tc.body+"\n" || w.Header().Get("Allow") != tc.allow || o.calls != tc.calls {
				t.Fatalf("status=%d allow=%q calls=%d body=%s", w.Code, w.Header().Get("Allow"), o.calls, w.Body.String())
			}
		})
	}
}

// A change that ends after its body decodes and whose synchronizer is then
// refused answers unavailable, not a synchronizer denial.
func TestDurableLastLoginMethodChangeEndedBeforeSynchronizerIsUnavailable(t *testing.T) {
	f, o, c, proof := durableMethodConfig(t)
	h := durableMethodHandler(t, c, "opt-in")
	r := durableMethodRequest(f, proof, "opt-in")
	r.Header.Del("X-CSRF-Token")
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	steps := 0
	restore := sessionhttp.SetDurableMethodBodyStep(func() { steps++; cancel() })
	defer restore()
	w := durableMethodServe(t, f, proof, h, r.WithContext(ctx))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || steps != 1 || o.calls != 0 {
		t.Fatalf("status=%d steps=%d calls=%d body=%s", w.Code, steps, o.calls, w.Body.String())
	}
}

// A read that ends after its retry-key check and before its query decodes
// answers unavailable before the owner runs.
func TestDurableLastLoginMethodReadEndedBeforeQueryIsUnavailable(t *testing.T) {
	f, o, c, proof := durableMethodConfig(t)
	h := durableMethodHandler(t, c, "read")
	r := durableMethodRequest(f, proof, "read")
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	steps := 0
	restore := sessionhttp.SetDurableMethodQueryStep(func() { steps++; cancel() })
	defer restore()
	w := durableMethodServe(t, f, proof, h, r.WithContext(ctx))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || steps != 1 || o.calls != 0 {
		t.Fatalf("status=%d steps=%d calls=%d body=%s", w.Code, steps, o.calls, w.Body.String())
	}
}
