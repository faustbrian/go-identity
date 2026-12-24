package identityhttp_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

func authLimiter(t *testing.T, clock func() time.Time) (*identityhttp.AuthRateLimiter, *safeShared) {
	t.Helper()
	store, err := memory.New(memory.Options{MaxKeys: 4096, Shards: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	shared := &safeShared{Store: store}
	l, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: shared, Namespace: "http-auth", Now: clock, IdentifierKey: [32]byte{1}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, shared
}

func TestSSODiscoveryIPUsesSharedAuthBudgetWithoutIdentifier(t *testing.T) {
	ctx := context.Background()
	limiter, backend := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	facts := safeFacts(t, "198.51.100.1")
	for range 19 {
		if result, err := limiter.AdmitOriginalFlow(ctx, facts); err != nil || !result.Allowed {
			t.Fatal("shared browser IP budget denied too early", err)
		}
	}
	if result, err := limiter.AdmitSSODiscoveryIP(ctx, facts); err != nil || !result.Allowed {
		t.Fatal("last shared IP debit was not available to discovery", err)
	}
	if result, err := limiter.AdmitSSODiscoveryIP(ctx, facts); !errors.Is(err, identityhttp.ErrRateLimited) || result.Allowed || result.RetryAfter != 30*time.Second {
		t.Fatal("discovery bypassed the existing auth IP limit or lost retry metadata", err)
	}
	if _, err := limiter.AdmitSSODiscoveryIP(ctx, identityhttp.NetworkFacts{}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("discovery accepted untrusted network facts", err)
	}
	backend.mode.Store(1)
	if result, err := limiter.AdmitSSODiscoveryIP(ctx, safeFacts(t, "198.51.100.2")); !errors.Is(err, identityhttp.ErrRateUnavailable) || result.Allowed {
		t.Fatal("shared rate outage allowed discovery", err)
	}
}

func TestAPIKeyVerificationIPUsesCanonicalSharedBudget(t *testing.T) {
	ctx := t.Context()
	limiter, backend := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	facts := safeFacts(t, "198.51.100.1")
	for range 19 {
		if result, err := limiter.AdmitOriginalFlow(ctx, facts); err != nil || !result.Allowed {
			t.Fatal("existing rate.auth budget denied too early", err)
		}
	}
	if result, err := limiter.AdmitAPIKeyVerificationIP(ctx, facts); err != nil || !result.Allowed {
		t.Fatal("last rate.auth debit was not available to verification", err)
	}
	if result, err := limiter.AdmitAPIKeyVerificationIP(ctx, facts); !errors.Is(err, identityhttp.ErrRateLimited) || result.Allowed || result.RetryAfter != 30*time.Second {
		t.Fatal("verification bypassed rate.auth or lost retry metadata", err)
	}
	backend.mode.Store(1)
	if result, err := limiter.AdmitAPIKeyVerificationIP(ctx, safeFacts(t, "198.51.100.2")); !errors.Is(err, identityhttp.ErrRateUnavailable) || result.Allowed {
		t.Fatal("shared rate outage allowed API-key verification", err)
	}
}

func TestAuthRateSplitDeliverySharesOriginalBudgets(t *testing.T) {
	l, backend := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	ctx := context.Background()
	facts := safeFacts(t, "198.51.100.1")
	for i := range 10 {
		if out, err := l.AdmitDeliveryIP(ctx, facts, "identity.password.reset-request"); err != nil || !out.Allowed {
			t.Fatal("reset IP denied early", i, err)
		}
		if out, err := l.AdmitDeliveryIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.reset-request", Identifier: fmt.Sprintf("reset%d@example.invalid", i)}); err != nil || !out.Allowed {
			t.Fatal("reset identifier double-debited IP", i, err)
		}
	}
	if out, err := l.Admit(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.reset-request", Identifier: "other@example.invalid"}); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 6*time.Minute {
		t.Fatal("split delivery escaped full admission IP budget", err, out)
	}
	l2, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	for range 5 {
		if out, err := l2.AdmitDeliveryIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.reset-request", Identifier: "same@example.invalid"}); err != nil || !out.Allowed {
			t.Fatal("reset destination denied early", err)
		}
	}
	if out, err := l2.Admit(ctx, safeFacts(t, "198.51.100.2"), identityhttp.AuthRateRequest{OperationID: "identity.password.reset-request", Identifier: "same@example.invalid"}); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 12*time.Minute {
		t.Fatal("split delivery escaped full destination budget", err, out)
	}
	for _, operation := range []string{"identity.password.signin", "identity.password.signup", "identity.password.reset-complete", "unknown"} {
		if _, err := l.AdmitDeliveryIP(ctx, facts, operation); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("non-delivery operation selected budget", operation, err)
		}
	}
	if _, err := l.AdmitDeliveryIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.reset-request", Identifier: "same@example.invalid", UserID: "claimed"}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("public reset selected a subject budget", err)
	}
	backend.mode.Store(1)
	if out, err := l.AdmitDeliveryIP(ctx, facts, "identity.password.reset-request"); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("reset delivery outage allowed IP", err, out)
	}
	if out, err := l.AdmitDeliveryIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.reset-request", Identifier: "outage@example.invalid"}); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("reset delivery outage allowed destination", err, out)
	}
}

func TestAuthRateCanonicalSigninIdentifierAndIP(t *testing.T) {
	now := func() time.Time { return time.Unix(1800000000, 0) }
	l, _ := authLimiter(t, now)
	for i := 0; i < 11; i++ {
		// Changing operation/IP cannot reset the shared signin identifier budget.
		op := "identity.otp.signin"
		if i%2 == 1 {
			op = "identity.password.signin"
		}
		out, err := l.Admit(context.Background(), safeFacts(t, fmt.Sprintf("198.51.100.%d", i+1)), identityhttp.AuthRateRequest{OperationID: op, Identifier: "person@example.invalid"})
		if i < 10 && (err != nil || !out.Allowed) {
			t.Fatal("identifier denied early", i, err)
		}
		if i == 10 && (!errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != time.Minute) {
			t.Fatal("identifier budget bypass", err, out)
		}
	}
	l2, _ := authLimiter(t, now)
	for i := 0; i < 21; i++ {
		out, err := l2.Admit(context.Background(), safeFacts(t, "198.51.100.1"), identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: fmt.Sprintf("person%d@example.invalid", i)})
		if i < 20 && (err != nil || !out.Allowed) {
			t.Fatal("IP denied early", i, err)
		}
		if i == 20 && (!errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 30*time.Second) {
			t.Fatal("IP bypass", err, out)
		}
	}
}

func TestAuthRateCanonicalSignupBudgetsAndRefill(t *testing.T) {
	var seconds atomic.Int64
	seconds.Store(1800000000)
	clock := func() time.Time { return time.Unix(seconds.Load(), 0) }
	l, _ := authLimiter(t, clock)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		op := "identity.password.signup"
		if i%2 == 1 {
			op = "identity.username.signup"
		}
		out, err := l.Admit(ctx, safeFacts(t, fmt.Sprintf("198.51.100.%d", i+1)), identityhttp.AuthRateRequest{OperationID: op, Identifier: "person@example.invalid"})
		if i < 3 && (err != nil || !out.Allowed) {
			t.Fatal("signup identifier denied early", i, err)
		}
		if i == 3 && (!errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != time.Hour) {
			// Primitive retry metadata is clamped to the transport's one-hour
			// ceiling; the actual 8-hour identifier refill remains unchanged.
			t.Fatal("signup identifier budget bypass", err, out)
		}
	}
	seconds.Add(8*60*60 - 1)
	if out, err := l.Admit(ctx, safeFacts(t, "198.51.100.9"), identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "person@example.invalid"}); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != time.Second {
		t.Fatal("signup identifier refilled early", err, out)
	}
	seconds.Add(1)
	if out, err := l.Admit(ctx, safeFacts(t, "198.51.100.9"), identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "person@example.invalid"}); err != nil || !out.Allowed {
		t.Fatal("signup identifier refill unavailable", err)
	}
	l2, _ := authLimiter(t, clock)
	for i := 0; i < 6; i++ {
		out, err := l2.Admit(ctx, safeFacts(t, "198.51.100.1"), identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: fmt.Sprintf("person%d@example.invalid", i)})
		if i < 5 && (err != nil || !out.Allowed) {
			t.Fatal("signup IP denied early", i, err)
		}
		if i == 5 && (!errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 12*time.Minute) {
			t.Fatal("signup IP budget bypass", err, out)
		}
	}
	seconds.Add(12 * 60)
	if out, err := l2.Admit(ctx, safeFacts(t, "198.51.100.1"), identityhttp.AuthRateRequest{OperationID: "identity.username.signup", Identifier: "refilled@example.invalid"}); err != nil || !out.Allowed {
		t.Fatal("signup IP refill unavailable", err)
	}
}

func TestAuthRateSplitSignupSharesBudgetsAndDeniesUnavailable(t *testing.T) {
	l, backend := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	ctx := context.Background()
	facts := safeFacts(t, "198.51.100.1")
	for i := 0; i < 5; i++ {
		if out, err := l.AdmitSignupIP(ctx, facts, "identity.password.signup"); err != nil || !out.Allowed {
			t.Fatal("split signup IP denied early", i, err)
		}
		if out, err := l.AdmitSignupIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: fmt.Sprintf("original%d@example.invalid", i)}); err != nil || !out.Allowed {
			t.Fatal("signup identifier double-debited IP", i, err)
		}
	}
	if out, err := l.Admit(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.username.signup", Identifier: "other@example.invalid"}); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != 12*time.Minute {
		t.Fatal("split signup differs from full IP budget", err, out)
	}
	l2, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	for range 3 {
		if out, err := l2.AdmitSignupIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "same@example.invalid"}); err != nil || !out.Allowed {
			t.Fatal("split signup identifier denied early", err)
		}
	}
	if out, err := l2.Admit(ctx, safeFacts(t, "198.51.100.2"), identityhttp.AuthRateRequest{OperationID: "identity.username.signup", Identifier: "same@example.invalid"}); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed {
		t.Fatal("split signup differs from full identifier budget", err)
	}
	for _, operation := range []string{"", "unknown", "identity.password.signin", "identity.otp.send"} {
		if _, err := l.AdmitSignupIP(ctx, facts, operation); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("foreign signup operation accepted")
		}
	}
	claimed := identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "valid@example.invalid", UserID: "claimed"}
	if _, err := l.AdmitSignupIdentifier(ctx, facts, claimed); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("signup subject override accepted")
	}
	if _, err := l.Admit(ctx, facts, claimed); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("full signup subject override accepted")
	}
	backend.mode.Store(1)
	if out, err := l.AdmitSignupIP(ctx, facts, "identity.password.signup"); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("signup IP outage allowed")
	}
	if out, err := l.AdmitSignupIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "valid@example.invalid"}); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("signup identifier outage allowed")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if out, err := l.AdmitSignupIP(canceled, facts, "identity.password.signup"); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("canceled signup admitted")
	}
	if _, err := (*identityhttp.AuthRateLimiter)(nil).AdmitSignupIP(ctx, facts, "identity.password.signup"); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("nil signup rate accepted")
	}
}

func TestAuthRateSignupIsolation(t *testing.T) {
	l, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if out, err := l.Admit(ctx, safeFacts(t, fmt.Sprintf("198.51.100.%d", i+1)), identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "same@example.invalid"}); err != nil || !out.Allowed {
			t.Fatal(err)
		}
	}
	for _, operation := range []string{"identity.password.signin", "identity.otp.send"} {
		if out, err := l.Admit(ctx, safeFacts(t, "198.51.100.1"), identityhttp.AuthRateRequest{OperationID: operation, Identifier: "same@example.invalid"}); err != nil || !out.Allowed {
			t.Fatal("signup reset or contaminated another profile", err)
		}
	}
	config := networkConfig()
	config.TenantHosts = []identityhttp.TenantHost{{Host: "other.example", TenantID: "other-tenant"}}
	resolver, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/password/signup", nil)
	r.Host, r.RemoteAddr = "other.example", "198.51.100.9:1234"
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := l.Admit(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "same@example.invalid"}); err != nil || !out.Allowed {
		t.Fatal("signup identifier budget crossed tenants", err)
	}
	for _, mode := range []int32{1, 2} {
		owner, backend := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
		backend.mode.Store(mode)
		if out, err := owner.Admit(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.password.signup", Identifier: "same@example.invalid"}); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
			t.Fatal("signup outage or ambiguity allowed", err)
		}
	}
}

func TestAuthRateSplitSigninPreservesOneSharedDebitPerDimension(t *testing.T) {
	l, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	ctx := context.Background()
	facts := safeFacts(t, "198.51.100.1")
	for i := 0; i < 20; i++ {
		if out, err := l.AdmitSigninIP(ctx, facts, "identity.otp.signin"); err != nil || !out.Allowed {
			t.Fatal("split IP denied early", i, err)
		}
		if out, err := l.AdmitSigninIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: fmt.Sprintf("original%d@example.invalid", i)}); err != nil || !out.Allowed {
			t.Fatal("identifier denied or IP double-debited", i, err)
		}
	}
	if out, err := l.AdmitSigninIP(ctx, facts, "identity.password.signin"); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed {
		t.Fatal("split IP differs from existing signin bucket")
	}
	l2, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	for i := 0; i < 10; i++ {
		if out, err := l2.AdmitSigninIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "same@example.invalid"}); err != nil || !out.Allowed {
			t.Fatal(err)
		}
	}
	if out, err := l2.Admit(ctx, safeFacts(t, "198.51.100.2"), identityhttp.AuthRateRequest{OperationID: "identity.password.signin", Identifier: "same@example.invalid"}); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed {
		t.Fatal("split identifier differs from existing bucket")
	}
}

func TestAuthRateSplitSigninRejectsInvalidAndUnavailable(t *testing.T) {
	l, b := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	ctx := context.Background()
	facts := safeFacts(t, "198.51.100.1")
	for _, op := range []string{"", "unknown", "identity.otp.send"} {
		if _, err := l.AdmitSigninIP(ctx, facts, op); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid signin selector accepted")
		}
	}
	if _, err := l.AdmitSigninIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "valid@example.invalid", UserID: "claimed"}); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("subject override accepted")
	}
	b.mode.Store(1)
	if out, err := l.AdmitSigninIP(ctx, facts, "identity.otp.signin"); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("IP outage allowed")
	}
	if out, err := l.AdmitSigninIdentifier(ctx, facts, identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "valid@example.invalid"}); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("identifier outage allowed")
	}
	if _, err := (*identityhttp.AuthRateLimiter)(nil).AdmitSigninIP(ctx, facts, "identity.otp.signin"); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("nil accepted")
	}
}

func TestAuthRateDeliveryIdentifierSubjectAndContinuousRefill(t *testing.T) {
	var millis atomic.Int64
	millis.Store(1800000000000)
	l, _ := authLimiter(t, func() time.Time { return time.UnixMilli(millis.Load()) })
	facts := safeFacts(t, "198.51.100.1")
	request := identityhttp.AuthRateRequest{OperationID: "identity.otp.send", Identifier: "person@example.invalid", UserID: "user-a"}
	for i := 0; i < 5; i++ {
		if out, err := l.Admit(context.Background(), facts, request); err != nil || !out.Allowed {
			t.Fatal(err)
		}
	}
	if out, err := l.Admit(context.Background(), facts, request); !errors.Is(err, identityhttp.ErrRateLimited) || out.RetryAfter != 12*time.Minute {
		t.Fatal("delivery budget", err, out)
	}
	millis.Add(6 * 60 * 1000)
	if out, err := l.Admit(context.Background(), facts, request); !errors.Is(err, identityhttp.ErrRateLimited) || out.RetryAfter != 6*time.Minute {
		t.Fatal("premature continuous refill", err, out)
	}
	millis.Add(6 * 60 * 1000)
	if out, err := l.Admit(context.Background(), facts, request); err != nil || !out.Allowed {
		t.Fatal("continuous refill unavailable", err)
	}
	l2, _ := authLimiter(t, func() time.Time { return time.UnixMilli(millis.Load()) })
	for i := 0; i < 11; i++ {
		out, err := l2.Admit(context.Background(), safeFacts(t, fmt.Sprintf("198.51.100.%d", i+1)), identityhttp.AuthRateRequest{OperationID: "identity.otp.send", Identifier: fmt.Sprintf("other%d@example.invalid", i), UserID: "user-a"})
		if i < 10 && (err != nil || !out.Allowed) {
			t.Fatal("subject denied early", err)
		}
		if i == 10 && (!errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed) {
			t.Fatal("subject budget bypass", err)
		}
	}
}

// AdmitDeliveryIP plus AdmitDeliveryDestination debit exactly the buckets of
// one Admit: they share the IP, destination and subject budgets with it.
func TestAuthRateDeliveryDestinationSplitSharesAdmitBuckets(t *testing.T) {
	ctx := context.Background()
	l, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	facts := safeFacts(t, "198.51.100.1")
	request := identityhttp.AuthRateRequest{OperationID: "identity.otp.send", Identifier: "person@example.invalid", UserID: "user-a"}
	// Three split admissions and two Admits spend the destination budget.
	for i := range 5 {
		if i%2 == 0 {
			if out, err := l.AdmitDeliveryIP(ctx, facts, request.OperationID); err != nil || !out.Allowed {
				t.Fatal("split IP", i, err)
			}
			if out, err := l.AdmitDeliveryDestination(ctx, facts, request); err != nil || !out.Allowed {
				t.Fatal("split destination", i, err)
			}
		} else if out, err := l.Admit(ctx, facts, request); err != nil || !out.Allowed {
			t.Fatal("admit", i, err)
		}
	}
	if _, err := l.AdmitDeliveryDestination(ctx, facts, request); !errors.Is(err, identityhttp.ErrRateLimited) {
		t.Fatal("split destination escaped the shared destination budget", err)
	}
	if _, err := l.Admit(ctx, facts, request); !errors.Is(err, identityhttp.ErrRateLimited) {
		t.Fatal("Admit escaped the destination budget spent by the split", err)
	}
	// The IP bucket (ten per hour) holds six debits: three split, two Admits
	// and the refused Admit, which still evaluates its IP bucket.
	other := request
	other.Identifier, other.UserID = "other@example.invalid", "user-b"
	for i := range 4 {
		if out, err := l.AdmitDeliveryIP(ctx, facts, other.OperationID); err != nil || !out.Allowed {
			t.Fatal("IP budget spent early", i, err)
		}
	}
	if _, err := l.AdmitDeliveryIP(ctx, facts, other.OperationID); !errors.Is(err, identityhttp.ErrRateLimited) {
		t.Fatal("split IP escaped the shared IP budget", err)
	}
	// The subject bucket is shared too: ten destinations from fresh IPs.
	l2, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	for i := range 11 {
		next := identityhttp.AuthRateRequest{OperationID: "identity.otp.send", Identifier: fmt.Sprintf("subject%d@example.invalid", i), UserID: "user-a"}
		_, err := l2.AdmitDeliveryDestination(ctx, safeFacts(t, fmt.Sprintf("198.51.100.%d", i+1)), next)
		if i < 10 && err != nil || i == 10 && !errors.Is(err, identityhttp.ErrRateLimited) {
			t.Fatal("split subject budget", i, err)
		}
	}
	// Only delivery operations and valid inputs are accepted.
	for _, bad := range []identityhttp.AuthRateRequest{{OperationID: "identity.otp.signin", Identifier: "person@example.invalid"}, {OperationID: "identity.otp.send"}, {OperationID: "unknown", Identifier: "person@example.invalid"}} {
		if _, err := l2.AdmitDeliveryDestination(ctx, facts, bad); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid split destination accepted", bad.OperationID, err)
		}
	}
	if _, err := (*identityhttp.AuthRateLimiter)(nil).AdmitDeliveryDestination(ctx, facts, request); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("nil limiter accepted")
	}
}

func TestAuthRateFailsClosedWithoutEmergencyOrSecretDisclosure(t *testing.T) {
	l, b := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	f := safeFacts(t, "198.51.100.1")
	r := identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "private@example.invalid"}
	for _, mode := range []int32{1, 2} {
		b.mode.Store(mode)
		if out, err := l.Admit(context.Background(), f, r); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed || out.RetryAfter != 0 {
			t.Fatal("outage granted admission", err)
		}
	}
	b.mode.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := l.Admit(ctx, f, r); err == nil || out.Allowed {
		t.Fatal("cancellation admitted")
	}
	for _, bad := range []identityhttp.AuthRateRequest{{OperationID: "identity.session.get", Identifier: r.Identifier}, {OperationID: r.OperationID}, {OperationID: r.OperationID, Identifier: "bad\nidentifier"}} {
		if out, err := l.Admit(context.Background(), f, bad); !errors.Is(err, identityhttp.ErrInvalidInput) || out.Allowed {
			t.Fatal("invalid rate selection admitted", err)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v %#+v", r, l), r.Identifier) {
		t.Fatal("diagnostics disclosed identifier")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if l.Configured() {
		t.Fatal("closed owner configured")
	}
	if out, err := l.Admit(context.Background(), f, r); err == nil || out.Allowed {
		t.Fatal("closed owner admitted")
	}
}

func TestAuthRateConcurrentIdentifierCeiling(t *testing.T) {
	l, _ := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		f := safeFacts(t, fmt.Sprintf("198.51.100.%d", i+1))
		wg.Go(func() {
			out, err := l.Admit(context.Background(), f, identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "person@example.invalid"})
			if err == nil && out.Allowed {
				allowed.Add(1)
			} else if !errors.Is(err, identityhttp.ErrRateLimited) {
				t.Error("unexpected denial", err)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 10 {
		t.Fatal("concurrent identifier ceiling", allowed.Load())
	}
}

type authRateProbe struct {
	*safeShared
	delay    time.Duration
	requests []ratelimit.Request
}

func (b *authRateProbe) AdmitStrict(ctx context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	b.requests = append(b.requests, r)
	if b.delay >= 0 {
		err, _ := ratelimit.NewBackendError(ratelimit.ErrRejected)
		return ratelimit.Decision{Limit: r.Policy.Limit(), Reason: ratelimit.ReasonLimited, Reset: r.Now.Add(time.Hour), RetryAfter: b.delay}, err
	}
	return b.safeShared.AdmitStrict(ctx, r)
}

func TestAuthRateRetryCeilingCannotOverflow(t *testing.T) {
	_, shared := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	probe := &authRateProbe{safeShared: shared}
	l, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: probe, Namespace: "retry-probe", Now: func() time.Time { return time.Unix(1800000000, 0) }, IdentifierKey: [32]byte{1}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	for _, tc := range []struct{ delay, want time.Duration }{{0, time.Second}, {time.Second + 1, 2 * time.Second}, {time.Duration(math.MaxInt64), time.Hour}} {
		probe.delay = tc.delay
		out, err := l.Admit(context.Background(), safeFacts(t, "198.51.100.1"), identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "person@example.invalid"})
		if !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed || out.RetryAfter != tc.want {
			t.Fatal("retry bound violated", tc.delay, out, err)
		}
	}
}

func TestAuthRateTenantIsolationAndPersistedKeyPrivacy(t *testing.T) {
	_, shared := authLimiter(t, func() time.Time { return time.Unix(1800000000, 0) })
	probe := &authRateProbe{safeShared: shared, delay: -1}
	l, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: probe, Namespace: "tenant-probe", Now: func() time.Time { return time.Unix(1800000000, 0) }, IdentifierKey: [32]byte{1}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	c := networkConfig()
	c.TenantHosts = append(c.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "tenant-b"})
	n, err := identityhttp.NewNetworkResolver(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"tenant.example", "other.example"} {
		for i := 0; i < 10; i++ {
			r := httptest.NewRequest("POST", "/v1/otp/signin", nil)
			r.Host = host
			r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", i+1)
			f, err := n.Resolve(r)
			if err != nil {
				t.Fatal(err)
			}
			if out, err := l.Admit(context.Background(), f, identityhttp.AuthRateRequest{OperationID: "identity.otp.signin", Identifier: "person@example.invalid"}); err != nil || !out.Allowed {
				t.Fatal("tenant budget conflated", host, i, err)
			}
		}
	}
	for _, request := range probe.requests {
		key := request.Key.String()
		if strings.Contains(key, "person") || strings.Contains(key, "tenant-a") || strings.Contains(key, "198.51.100") || request.Policy.Consistency() != ratelimit.ConsistencyStrong {
			t.Fatal("unsafe persisted dimension")
		}
	}
	if probe.requests[1].Key.String() == probe.requests[21].Key.String() {
		t.Fatal("tenant identifier digests collided")
	}
}
