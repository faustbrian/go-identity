package identityhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func TestOAuthConsentUpdateSelectsExactStoredSynchronizer(t *testing.T) {
	const operation = "identity.oauth-server.consent-update"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	legacy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	for _, policy := range []identityhttp.CSRFPolicy{stored, legacy} {
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: operation, Handler: http.NotFoundHandler(),
			CSRF: policy, MaximumSerializedBytes: 4096,
		})
		if err != nil {
			t.Fatal("own-consent narrowing profile unavailable", err)
		}
		feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: []identityhttp.OperationDescriptor{op}})
		if err != nil {
			t.Fatal(err)
		}
		selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil || len(selected) != 1 {
			t.Fatal("narrowing profile did not survive composition", err)
		}
		got := selected[0]
		authorization := identityhttp.RouteAuthorization{Access: "fresh", Policy: "authenticated subject policy: fresh"}
		if got.Record.OperationID != operation || got.Record.OpenAPIOperationID != operation ||
			got.Route.Method != http.MethodPost || got.Route.Path != "/v1/oauth-server/consent-update" ||
			got.Record.Method != got.Route.Method || got.Record.Path != got.Route.Path ||
			got.Route.Authorization != authorization || got.Record.Authorization != authorization ||
			got.Record.Idempotency != "keyed" || got.Route.RatePolicy != "rate.secret" || got.Record.RatePolicy != "rate.secret" ||
			got.Route.CSRF != policy || got.Record.CSRFOrigin != policy {
			t.Fatal("narrowing selection changed canonical route, fresh authorization, keyed custody, rate or CSRF")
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
		}); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("narrowing accepted a different stored-synchronizer profile", err)
		}
	}
	for _, operation := range []string{"identity.oauth-server.consent-get", "identity.oauth-server.consent-list"} {
		if _, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: operation, Handler: http.NotFoundHandler(), CSRF: stored, MaximumSerializedBytes: 4096,
		}); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("narrowing broadened own-consent read selection", operation, err)
		}
	}
}

func TestOAuthConsentUpdateSplitAdmissionSharesSecretBudgetsAndOriginalKey(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	request := secretRequest(t)
	request.OperationID = "identity.oauth-server.consent-update"
	if _, err := limiter.Admit(t.Context(), facts, request); err != nil {
		t.Fatal(err)
	}
	combined := backend.last
	commands := map[string]bool{combined.CommandID: true}
	var subject ratelimit.AtomicBatchRequest
	for attempt := range 3 {
		if out, err := limiter.AdmitOAuthConsentUpdateIP(t.Context(), facts); err != nil || !out.Allowed {
			t.Fatal("narrowing IP admission denied", out, err)
		}
		ip := backend.last
		if len(ip.Requests) != 1 || ip.Requests[0].Key != combined.Requests[0].Key || ip.CommandID == "" || commands[ip.CommandID] {
			t.Fatal("narrowing ingress did not use a fresh debit in the existing shared IP bucket")
		}
		commands[ip.CommandID] = true
		key := secretRequest(t).IdempotencyKey
		if out, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), facts, request.UserID, key); err != nil || !out.Allowed {
			t.Fatal("narrowing subject admission denied", out, err)
		}
		current := backend.last
		if len(current.Requests) != 1 || current.Requests[0].Key != combined.Requests[1].Key || current.CommandID == "" || commands[current.CommandID] {
			t.Fatal("narrowing subject admission recounted IP, added a challenge or reused the combined debit domain")
		}
		if attempt == 0 {
			subject = current
		} else if current.CommandID != subject.CommandID {
			t.Fatal("the original key lost stable subject-debit identity")
		}
		for _, debit := range []ratelimit.AtomicBatchRequest{ip, current} {
			bucket := debit.Requests[0]
			if bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute || bucket.Policy.Algorithm() != ratelimit.TokenBucket ||
				bucket.Policy.Consistency() != ratelimit.ConsistencyStrong || bucket.Policy.FailureMode() != ratelimit.FailClosed || bucket.Cost != 1 {
				t.Fatal("narrowing changed the existing shared secret rate policy")
			}
		}
	}
	if out, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), safeFacts(t, "198.51.100.2"), request.UserID, request.IdempotencyKey); err != nil || !out.Allowed ||
		len(backend.last.Requests) != 1 || backend.last.CommandID != subject.CommandID || backend.last.Requests[0].Key != subject.Requests[0].Key {
		t.Fatal("the current trusted IP changed original-key subject custody", out, err)
	}
	otherKey, err := identity.NewIdempotencyKey([]byte("synthetic-other-consent-update"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), facts, request.UserID, otherKey); err != nil || backend.last.CommandID == subject.CommandID || backend.last.Requests[0].Key != subject.Requests[0].Key {
		t.Fatal("a different original key reused the subject command or reset the shared budget", err)
	}
	if _, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), facts, "other-user", request.IdempotencyKey); err != nil || backend.last.CommandID == subject.CommandID || backend.last.Requests[0].Key == subject.Requests[0].Key {
		t.Fatal("distinct verified subjects shared a subject command or bucket", err)
	}
	config := networkConfig()
	config.TenantHosts = append(config.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "other-tenant"})
	network, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/oauth-server/consent-update", nil)
	r.Host, r.RemoteAddr = "other.example", "198.51.100.1:1234"
	otherTenant, err := network.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limiter.AdmitOAuthConsentUpdateIP(t.Context(), otherTenant); err != nil || backend.last.Requests[0].Key != combined.Requests[0].Key {
		t.Fatal("tenant boundary reset the deployment-wide trusted IP budget", err)
	}
	if _, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), otherTenant, request.UserID, request.IdempotencyKey); err != nil || backend.last.CommandID == subject.CommandID || backend.last.Requests[0].Key == subject.Requests[0].Key {
		t.Fatal("narrowing subject command or bucket lost the authenticated tenant boundary", err)
	}
	if _, err := limiter.AdmitOAuthConsentDeleteSubject(t.Context(), facts, request.UserID); err != nil || len(backend.last.Requests) != 1 || backend.last.Requests[0].Key != subject.Requests[0].Key || backend.last.CommandID == subject.CommandID {
		t.Fatal("narrowing changed repeat withdrawal's shared subject budget or fresh correlation", err)
	}
}

func TestOAuthConsentUpdateAdmissionRetainsSharedFailureSemantics(t *testing.T) {
	for _, phase := range []string{"ip", "subject"} {
		t.Run(phase, func(t *testing.T) {
			limiter, backend := secretLimiter(t)
			facts := safeFacts(t, "198.51.100.1")
			request := secretRequest(t)
			admit := func(ctx context.Context, facts identityhttp.NetworkFacts) (identityhttp.AuthRateResult, error) {
				if phase == "subject" {
					return limiter.AdmitOAuthConsentUpdateSubject(ctx, facts, request.UserID, request.IdempotencyKey)
				}
				return limiter.AdmitOAuthConsentUpdateIP(ctx, facts)
			}
			for _, mode := range []int{1, 2, 3, 4} {
				backend.mode = mode
				want := identityhttp.ErrRateUnavailable
				if mode == 1 {
					want = identityhttp.ErrRateLimited
				}
				before := backend.calls
				out, err := admit(t.Context(), facts)
				if out.Allowed || !errors.Is(err, want) || backend.calls != before+1 {
					t.Fatal("narrowing admission did not fail closed without retry or fallback", out, err)
				}
				if mode == 1 && out.RetryAfter != 2*time.Second || mode != 1 && out.RetryAfter != 0 {
					t.Fatal("narrowing admission changed bounded retry semantics", out)
				}
			}
			backend.mode = 0
			before := backend.calls
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if out, err := admit(ctx, facts); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before {
				t.Fatal("canceled narrowing admission dispatched or succeeded", out, err)
			}
			ctx, cancel = context.WithDeadline(t.Context(), time.Unix(1, 0))
			defer cancel()
			if out, err := admit(ctx, facts); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before {
				t.Fatal("expired narrowing admission dispatched or succeeded", out, err)
			}
			ctx, cancel = context.WithCancel(t.Context())
			defer cancel()
			backend.cancel = cancel
			if out, err := admit(ctx, facts); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before+1 {
				t.Fatal("cancellation after dispatch granted narrowing admission", out, err)
			}
		})
	}
}

func TestOAuthConsentUpdateRejectsInvalidInputsBeforeDispatch(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	request := secretRequest(t)
	network, err := identityhttp.NewNetworkResolver(networkConfig())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/oauth-server/consent-update", nil)
	r.Host, r.RemoteAddr = "login.example", "198.51.100.1:1234"
	publicFacts, err := network.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct {
		ctx   context.Context
		facts identityhttp.NetworkFacts
	}{
		{nil, facts},
		{t.Context(), identityhttp.NetworkFacts{}},
		{t.Context(), publicFacts},
	} {
		if out, err := limiter.AdmitOAuthConsentUpdateIP(invalid.ctx, invalid.facts); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid IP admission input succeeded", out, err)
		}
		if out, err := limiter.AdmitOAuthConsentUpdateSubject(invalid.ctx, invalid.facts, request.UserID, request.IdempotencyKey); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid subject admission input succeeded", out, err)
		}
	}
	for _, user := range []identity.UserID{"", "invalid\nuser", identity.UserID(strings.Repeat("u", 129))} {
		if out, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), facts, user, request.IdempotencyKey); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid verified subject succeeded", out, err)
		}
	}
	if out, err := limiter.AdmitOAuthConsentUpdateSubject(t.Context(), facts, request.UserID, identity.IdempotencyKey{}); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("absent original key succeeded", out, err)
	}
	if backend.calls != 0 {
		t.Fatal("invalid narrowing admission dispatched to shared storage")
	}
	if err := limiter.Close(); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []*identityhttp.KeyedSecretRateLimiter{nil, {}, limiter} {
		if out, err := owner.AdmitOAuthConsentUpdateIP(t.Context(), facts); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid or closed IP admission owner succeeded", out, err)
		}
		if out, err := owner.AdmitOAuthConsentUpdateSubject(t.Context(), facts, request.UserID, request.IdempotencyKey); out != (identityhttp.AuthRateResult{}) || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid or closed subject admission owner succeeded", out, err)
		}
	}
	if backend.calls != 0 {
		t.Fatal("invalid or closed narrowing owner dispatched to shared storage")
	}
}
