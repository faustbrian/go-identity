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

type scimConnectionRotateAdmission interface {
	AdmitSCIMConnectionRotate(context.Context, identityhttp.NetworkFacts, identity.UserID) (identityhttp.AuthRateResult, error)
}

func scimRotationAdmission(t *testing.T, limiter *identityhttp.KeyedSecretRateLimiter) scimConnectionRotateAdmission {
	t.Helper()
	admission, ok := any(limiter).(scimConnectionRotateAdmission)
	if !ok {
		t.Fatal("KeyedSecretRateLimiter is missing the exact keyless SCIM connection rotation admission method")
	}
	return admission
}

func TestSCIMConnectionRotateSelectsOnlyExactStoredSynchronizer(t *testing.T) {
	const operation = "identity.scim.connection-rotate"
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	legacy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
	for _, tc := range []struct {
		name, operation string
		csrf            identityhttp.CSRFPolicy
		want            bool
	}{
		{"stored", operation, stored, true},
		{"canonical catalog", operation, legacy, true},
		{"bearer forbidden", operation, identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, false},
		{"alternate header", operation, identityhttp.CSRFPolicy{Mode: stored.Mode, TokenHeader: "X-Other-CSRF", RefererFallback: stored.RefererFallback}, false},
		{"independent age", operation, identityhttp.CSRFPolicy{Mode: stored.Mode, TokenHeader: stored.TokenHeader, TokenMaximumAge: time.Minute, RefererFallback: stored.RefererFallback}, false},
		{"referer fallback", operation, identityhttp.CSRFPolicy{Mode: stored.Mode, TokenHeader: stored.TokenHeader, RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS}, false},
		{"create not widened", "identity.scim.connection-create", stored, false},
		{"delete not widened", "identity.scim.connection-delete", stored, false},
		{"reconcile not widened", "identity.scim.connection-reconcile", stored, false},
		{"token revoke not widened", "identity.scim.connection-token-revoke", stored, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
				Owner: "scim", OperationID: tc.operation, Handler: http.NotFoundHandler(),
				CSRF: tc.csrf, MaximumSerializedBytes: 4096,
			})
			if (err == nil) != tc.want {
				t.Fatalf("canonical selection accepted=%t, want %t: %v", err == nil, tc.want, err)
			}
			if !tc.want {
				return
			}
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal(err)
			}
			selected, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(selected) != 1 {
				t.Fatalf("selected rotation did not survive feature composition: %v", err)
			}
			got := selected[0]
			if got.Record.OperationID != operation || got.Record.OpenAPIOperationID != operation ||
				got.Route.Method != http.MethodPost || got.Route.Path != "/v1/scim/connection-rotate" ||
				got.Record.Method != got.Route.Method || got.Record.Path != got.Route.Path {
				t.Fatal("selected rotation changed canonical operation or exact POST route")
			}
			wantAuthorization := identityhttp.RouteAuthorization{Access: "org:scim-write", Policy: "resource authorization policy: org:scim-write"}
			if got.Record.Authorization != wantAuthorization || got.Route.Authorization != wantAuthorization ||
				got.Record.Idempotency != "rotate" || got.Record.RatePolicy != "rate.secret" || got.Route.RatePolicy != "rate.secret" ||
				got.Route.CSRF != tc.csrf || got.Record.CSRFOrigin != tc.csrf {
				t.Fatal("selected rotation changed authority, non-keyed rotation custody, secret rate, or exact CSRF profile")
			}
		})
	}
}

func TestSCIMConnectionRotateAdmissionSharesSecretBudgetsWithFreshDebits(t *testing.T) {
	limiter, backend := secretLimiter(t)
	admission := scimRotationAdmission(t, limiter)
	facts := safeFacts(t, "198.51.100.1")
	const actor identity.UserID = "user-secret"
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), facts, actor); err != nil || !out.Allowed {
		t.Fatal("keyless rotation denied", out, err)
	}
	first := backend.last
	if len(first.Requests) != 2 || first.CommandID == "" || backend.calls != 1 {
		t.Fatal("rotation must atomically charge exactly IP and tenant/actor without a challenge or domain reservation")
	}
	for _, bucket := range first.Requests {
		if bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute ||
			bucket.Policy.Algorithm() != ratelimit.TokenBucket || bucket.Policy.Consistency() != ratelimit.ConsistencyStrong ||
			bucket.Policy.FailureMode() != ratelimit.FailClosed || bucket.Cost != 1 {
			t.Fatal("rotation lost the fixed full secret admission policy")
		}
		if strings.Contains(bucket.Key.String(), string(actor)) || strings.Contains(bucket.Key.String(), "198.51.100.1") {
			t.Fatal("rotation disclosed raw rate dimensions")
		}
	}
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), facts, actor); err != nil || !out.Allowed ||
		backend.last.CommandID == first.CommandID || backend.last.Requests[0].Key != first.Requests[0].Key || backend.last.Requests[1].Key != first.Requests[1].Key {
		t.Fatal("a repeated rotation reused a debit command or reset shared secret buckets", err)
	}
	if out, err := limiter.Admit(t.Context(), facts, secretRequest(t)); err != nil || !out.Allowed ||
		backend.last.Requests[0].Key != first.Requests[0].Key || backend.last.Requests[1].Key != first.Requests[1].Key {
		t.Fatal("rotation isolated the existing keyed-secret budgets", err)
	}
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), safeFacts(t, "198.51.100.2"), actor); err != nil || !out.Allowed ||
		backend.last.Requests[0].Key == first.Requests[0].Key || backend.last.Requests[1].Key != first.Requests[1].Key {
		t.Fatal("rotation did not retain the tenant/actor budget across exact trusted IP changes", err)
	}
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), facts, "other-actor"); err != nil || !out.Allowed ||
		backend.last.Requests[0].Key != first.Requests[0].Key || backend.last.Requests[1].Key == first.Requests[1].Key {
		t.Fatal("rotation did not share the trusted IP budget across distinct actors", err)
	}
	config := networkConfig()
	config.TenantHosts = append(config.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "other-tenant"})
	network, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/scim/connection-rotate", nil)
	request.Host, request.RemoteAddr = "other.example", "198.51.100.1:1234"
	otherTenant, err := network.Resolve(request)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), otherTenant, actor); err != nil || !out.Allowed ||
		backend.last.Requests[0].Key != first.Requests[0].Key || backend.last.Requests[1].Key == first.Requests[1].Key {
		t.Fatal("rotation conflated tenant/actor identity or reset the deployment-wide IP budget", err)
	}
	before := backend.calls
	keyed := secretRequest(t)
	keyed.OperationID = "identity.scim.connection-rotate"
	if out, err := limiter.Admit(t.Context(), facts, keyed); !errors.Is(err, identityhttp.ErrInvalidInput) || out.Allowed || backend.calls != before {
		t.Fatal("rotation gained keyed-secret admission instead of keyless rotation custody", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	original := identityhttp.OriginalCommandSecretRateRequest{OperationID: keyed.OperationID, UserID: actor, CommandID: command}
	if out, err := limiter.AdmitOriginalCommand(t.Context(), facts, original); !errors.Is(err, identityhttp.ErrInvalidInput) || out.Allowed || backend.calls != before {
		t.Fatal("rotation gained retained original-command admission", err)
	}
}

func TestSCIMConnectionRotateAdmissionRejectsUnavailableAndInvalidInputs(t *testing.T) {
	limiter, backend := secretLimiter(t)
	admission := scimRotationAdmission(t, limiter)
	facts := safeFacts(t, "198.51.100.1")
	backend.mode = 1
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), facts, "user-secret"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 3*time.Second {
		t.Fatal("rotation lost the longest rounded atomic rejection", out, err)
	}
	for _, mode := range []int{2, 3, 4, 5} {
		backend.mode = mode
		if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), facts, "user-secret"); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed || out.RetryAfter != 0 {
			t.Fatal("rotation admitted an unknown, unavailable, panicking, or contradictory atomic outcome", mode, out, err)
		}
	}
	backend.mode = 0
	before := backend.calls
	for _, input := range []struct {
		ctx   context.Context
		facts identityhttp.NetworkFacts
		actor identity.UserID
	}{
		{nil, facts, "user-secret"},
		{t.Context(), identityhttp.NetworkFacts{}, "user-secret"},
		{t.Context(), facts, ""},
	} {
		if out, err := admission.AdmitSCIMConnectionRotate(input.ctx, input.facts, input.actor); !errors.Is(err, identityhttp.ErrInvalidInput) || out.Allowed || backend.calls != before {
			t.Fatal("unbound rotation input reached atomic admission", out, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := admission.AdmitSCIMConnectionRotate(ctx, facts, "user-secret"); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed || backend.calls != before {
		t.Fatal("pre-canceled rotation reached atomic admission", out, err)
	}
	if err := limiter.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := admission.AdmitSCIMConnectionRotate(t.Context(), facts, "user-secret"); !errors.Is(err, identityhttp.ErrInvalidInput) || out.Allowed || backend.calls != before {
		t.Fatal("closed rotation admission reached borrowed backend", out, err)
	}
}
