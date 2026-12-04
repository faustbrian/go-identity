package identityhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func TestOAuthConsentDeleteSelectsExactStoredSynchronizer(t *testing.T) {
	const operation = "identity.oauth-server.consent-delete"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	legacy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	for _, policy := range []identityhttp.CSRFPolicy{stored, legacy} {
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: operation, Handler: http.NotFoundHandler(),
			CSRF: policy, MaximumSerializedBytes: 4096,
		})
		if err != nil {
			t.Fatal("own-consent withdrawal profile unavailable", err)
		}
		feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal(err)
		}
		selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil || len(selected) != 1 {
			t.Fatal("withdrawal profile did not survive composition", err)
		}
		got := selected[0]
		authorization := identityhttp.RouteAuthorization{Access: "fresh", Policy: "authenticated subject policy: fresh"}
		if got.Record.OperationID != operation || got.Record.OpenAPIOperationID != operation ||
			got.Route.Method != http.MethodPost || got.Route.Path != "/v1/oauth-server/consent-delete" ||
			got.Record.Method != got.Route.Method || got.Record.Path != got.Route.Path ||
			got.Route.Authorization != authorization || got.Record.Authorization != authorization ||
			got.Record.Idempotency != "repeat" || got.Route.RatePolicy != "rate.secret" || got.Record.RatePolicy != "rate.secret" ||
			got.Route.CSRF != policy || got.Record.CSRFOrigin != policy {
			t.Fatal("withdrawal selection changed canonical route, fresh authorization, repeat custody, rate or CSRF")
		}
	}
	for _, policy := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		if _, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: operation, Handler: http.NotFoundHandler(), CSRF: policy, MaximumSerializedBytes: 4096,
		}); err == nil {
			t.Fatal("withdrawal accepted a different stored-synchronizer profile")
		}
	}
	for _, operation := range []string{"identity.oauth-server.consent-get", "identity.oauth-server.consent-list"} {
		if _, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: operation, Handler: http.NotFoundHandler(), CSRF: stored, MaximumSerializedBytes: 4096,
		}); err == nil {
			t.Fatal("withdrawal broadened own-consent read selection", operation)
		}
	}
}

func TestOAuthConsentDeleteAdmissionSharesExistingSecretBudgets(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	const user identity.UserID = "user-secret"
	if _, err := limiter.Admit(t.Context(), facts, secretRequest(t)); err != nil {
		t.Fatal(err)
	}
	shared := backend.last
	commands := map[string]bool{shared.CommandID: true}
	for range 2 {
		if out, err := limiter.AdmitOAuthConsentDeleteIP(t.Context(), facts); err != nil || !out.Allowed {
			t.Fatal("withdrawal IP admission denied", out, err)
		}
		ip := backend.last
		if len(ip.Requests) != 1 || ip.Requests[0].Key != shared.Requests[0].Key || ip.CommandID == "" || commands[ip.CommandID] {
			t.Fatal("withdrawal IP admission did not use a fresh debit in the existing shared IP bucket")
		}
		commands[ip.CommandID] = true
		if out, err := limiter.AdmitOAuthConsentDeleteSubject(t.Context(), facts, user); err != nil || !out.Allowed {
			t.Fatal("withdrawal subject admission denied", out, err)
		}
		subject := backend.last
		if len(subject.Requests) != 1 || subject.Requests[0].Key != shared.Requests[1].Key || subject.CommandID == "" || commands[subject.CommandID] {
			t.Fatal("withdrawal subject admission recounted IP, added a challenge or reused debit correlation")
		}
		commands[subject.CommandID] = true
		for _, debit := range []ratelimit.AtomicBatchRequest{ip, subject} {
			bucket := debit.Requests[0]
			if bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute || bucket.Policy.Algorithm() != ratelimit.TokenBucket ||
				bucket.Policy.Consistency() != ratelimit.ConsistencyStrong || bucket.Policy.FailureMode() != ratelimit.FailClosed || bucket.Cost != 1 {
				t.Fatal("withdrawal changed the existing shared secret rate policy")
			}
		}
	}
	if _, err := limiter.AdmitOAuthConsentDeleteSubject(t.Context(), safeFacts(t, "198.51.100.2"), user); err != nil || backend.last.Requests[0].Key != shared.Requests[1].Key {
		t.Fatal("subject budget changed with the current trusted IP", err)
	}
	if _, err := limiter.AdmitOAuthConsentDeleteSubject(t.Context(), facts, "other-user"); err != nil || backend.last.Requests[0].Key == shared.Requests[1].Key {
		t.Fatal("distinct authenticated subjects shared a subject bucket", err)
	}
	config := networkConfig()
	config.TenantHosts = append(config.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "other-tenant"})
	network, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/oauth-server/consent-delete", nil)
	request.Host, request.RemoteAddr = "other.example", "198.51.100.1:1234"
	otherTenant, err := network.Resolve(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limiter.AdmitOAuthConsentDeleteIP(t.Context(), otherTenant); err != nil || backend.last.Requests[0].Key != shared.Requests[0].Key {
		t.Fatal("tenant boundary reset the deployment-wide trusted IP budget", err)
	}
	if _, err := limiter.AdmitOAuthConsentDeleteSubject(t.Context(), otherTenant, user); err != nil || backend.last.Requests[0].Key == shared.Requests[1].Key {
		t.Fatal("withdrawal subject budget lost the authenticated tenant boundary", err)
	}
}

func TestOAuthConsentDeleteAdmissionRetainsSharedFailureSemantics(t *testing.T) {
	for _, subject := range []bool{false, true} {
		limiter, backend := secretLimiter(t)
		facts := safeFacts(t, "198.51.100.1")
		admit := func(ctx context.Context, facts identityhttp.NetworkFacts) (identityhttp.AuthRateResult, error) {
			if subject {
				return limiter.AdmitOAuthConsentDeleteSubject(ctx, facts, "user-secret")
			}
			return limiter.AdmitOAuthConsentDeleteIP(ctx, facts)
		}
		for _, mode := range []int{1, 2, 3} {
			backend.mode = mode
			want := identityhttp.ErrRateUnavailable
			if mode == 1 {
				want = identityhttp.ErrRateLimited
			}
			before := backend.calls
			out, err := admit(t.Context(), facts)
			if out.Allowed || !errors.Is(err, want) || backend.calls != before+1 {
				t.Fatal("withdrawal admission did not retain denial without retry or fallback", out, err)
			}
		}
		before := backend.calls
		if _, err := admit(nil, facts); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
			t.Fatal("nil context dispatched withdrawal admission", err)
		}
		if _, err := admit(t.Context(), identityhttp.NetworkFacts{}); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
			t.Fatal("absent trusted facts dispatched withdrawal admission", err)
		}
		if err := limiter.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := admit(t.Context(), facts); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
			t.Fatal("closed limiter dispatched withdrawal admission", err)
		}
	}
}
