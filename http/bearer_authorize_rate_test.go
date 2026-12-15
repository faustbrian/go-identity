package identityhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func TestBearerAuthorizeIngressChargesFreshSharedIPOnly(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	if _, err := limiter.AdmitSessionTransferIP(t.Context(), facts, "identity.session.transfer-generate"); err != nil {
		t.Fatal(err)
	}
	sharedIP := backend.last.Requests[0].Key
	commands := map[string]bool{backend.last.CommandID: true}
	if _, err := limiter.AdmitSessionBearerIssueIP(t.Context(), facts); err != nil {
		t.Fatal(err)
	}
	commands[backend.last.CommandID] = true
	for i := 0; i < 2; i++ {
		out, err := limiter.AdmitSessionBearerAuthorizeIP(t.Context(), facts)
		debit := backend.last
		if err != nil || !out.Allowed || len(debit.Requests) != 1 || debit.CommandID == "" || commands[debit.CommandID] {
			t.Fatal("bearer authorization did not charge one fresh IP-only ingress", err)
		}
		commands[debit.CommandID] = true
		bucket := debit.Requests[0]
		if bucket.Key != sharedIP || bucket.Cost != 1 || bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute ||
			bucket.Policy.Algorithm() != ratelimit.TokenBucket || bucket.Policy.Consistency() != ratelimit.ConsistencyStrong || bucket.Policy.FailureMode() != ratelimit.FailClosed {
			t.Fatal("bearer authorization selected another IP budget or a subject bucket")
		}
	}
	if backend.calls != 4 {
		t.Fatal("the ingress added a retry or omitted a debit")
	}
}

func TestBearerAuthorizeIPDenialAndUnknownRemainClosed(t *testing.T) {
	for _, mode := range []int{1, 2, 3, 4} {
		limiter, backend := secretLimiter(t)
		backend.mode = mode
		out, err := limiter.AdmitSessionBearerAuthorizeIP(t.Context(), safeFacts(t, "198.51.100.1"))
		if out.Allowed || backend.calls != 1 {
			t.Fatal("rejected or uncertain ingress admitted, retried or skipped the native rate owner")
		}
		if mode == 1 {
			if !errors.Is(err, identityhttp.ErrRateLimited) || out.RetryAfter != 2*time.Second {
				t.Fatal("known denial lost its bounded rounded retry metadata", err)
			}
		} else if !errors.Is(err, identityhttp.ErrRateUnavailable) || out.RetryAfter != 0 {
			t.Fatal("uncertain admission became a known denial or leaked a retry hint", err)
		}
	}
}

func TestBearerAuthorizeIPRejectsUnboundInputsBeforeDispatch(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	if _, err := limiter.AdmitSessionBearerAuthorizeIP(nil, facts); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("missing context reached admission", err)
	}
	if _, err := limiter.AdmitSessionBearerAuthorizeIP(t.Context(), identityhttp.NetworkFacts{}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("unbound network facts reached admission", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := limiter.AdmitSessionBearerAuthorizeIP(ctx, facts); !errors.Is(err, identityhttp.ErrRateUnavailable) {
		t.Fatal("canceled ingress reached admission", err)
	}
	if err := limiter.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := limiter.AdmitSessionBearerAuthorizeIP(t.Context(), facts); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != 0 {
		t.Fatal("closed or unbound ingress changed the native budget", err)
	}
}
