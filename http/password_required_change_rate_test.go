package identityhttp_test

import (
	"context"
	"errors"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRequiredPasswordChangeIngressUsesExistingSecretIPBudget(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	if _, err := limiter.Admit(t.Context(), facts, secretRequest(t)); err != nil {
		t.Fatal(err)
	}
	shared := backend.last
	seen := map[string]bool{shared.CommandID: true}
	for range 2 {
		out, err := limiter.AdmitRequiredPasswordChangeIP(t.Context(), facts)
		if err != nil || !out.Allowed || len(backend.last.Requests) != 1 || backend.last.Requests[0].Key != shared.Requests[0].Key || backend.last.Requests[0].Policy != shared.Requests[0].Policy || seen[backend.last.CommandID] {
			t.Fatal("required ingress changed shared IP policy or reused unauthenticated debit", err)
		}
		seen[backend.last.CommandID] = true
	}
	for _, mode := range []int{1, 2, 3, 4} {
		backend.mode = mode
		out, err := limiter.AdmitRequiredPasswordChangeIP(t.Context(), facts)
		if err == nil || out.Allowed {
			t.Fatal("failed required ingress admitted native work")
		}
	}
	backend.mode = 0
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	before := backend.calls
	if out, err := limiter.AdmitRequiredPasswordChangeIP(cancelled, facts); out.Allowed || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before {
		t.Fatal("cancelled required ingress dispatched")
	}
	if err := limiter.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := limiter.AdmitRequiredPasswordChangeIP(t.Context(), facts); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
		t.Fatal("closed required ingress dispatched")
	}
}
