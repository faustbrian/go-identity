package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestSendWaitCoversIntervalAndHourlyLimit(t *testing.T) {
	p := otp.CodeProfileSpec{ResendInterval: time.Minute, MaximumSends: 3}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if got := sendWait(p, nil, now); got != 0 {
		t.Fatal("first send waits", got)
	}
	if got := sendWait(p, []time.Time{now.Add(-20 * time.Second)}, now); got != 40*time.Second {
		t.Fatal("resend interval wait", got)
	}
	if got := sendWait(p, []time.Time{now.Add(-2 * time.Minute)}, now); got != 0 {
		t.Fatal("interval passed", got)
	}
	full := []time.Time{now.Add(-50 * time.Minute), now.Add(-30 * time.Minute), now.Add(-10 * time.Minute)}
	if got := sendWait(p, full, now); got != 10*time.Minute {
		t.Fatal("hourly limit waits for the oldest send", got)
	}
	// An old send outside the hour no longer counts.
	if got := sendWait(p, append([]time.Time{now.Add(-61 * time.Minute)}, full[1:]...), now); got != 0 {
		t.Fatal("send outside the hour counted", got)
	}
}

func TestSendLimitedErrorBounds(t *testing.T) {
	for _, c := range []struct{ in, want time.Duration }{{0, time.Second}, {1500 * time.Millisecond, 2 * time.Second}, {3 * time.Hour, time.Hour}, {40 * time.Second, 40 * time.Second}} {
		if got := otp.NewSendLimitedError(c.in).RetryAfter; got != c.want {
			t.Fatal("retry bounds", c.in, got, c.want)
		}
	}
	if !errors.As(sendLimitedError{retry: time.Second}, new(sendLimitedError)) {
		t.Fatal("typed refusal")
	}
}

// TestKernelAllowsTheOTPSendLimitedCodeForEveryOTPSend pins the kernel's
// operation list to this owner's send operations, so they cannot drift.
func TestKernelAllowsTheOTPSendLimitedCodeForEveryOTPSend(t *testing.T) {
	for _, subject := range []identity.FeatureSubjectRequirement{identity.FeatureSubjectUser, identity.FeatureSubjectAnonymousFlow} {
		for _, op := range []identity.FeatureOperation{issuanceOperation(subject), suppressedSendOperation(subject)} {
			if !kernel.OTPSendLimitedOperation(op) {
				t.Fatal("kernel refuses the OTP send-limited code for", op.SchemaID)
			}
		}
	}
}

// An owner that does not journal the refusal yet keeps its invalid-command
// path (an outage, never a conflict) until its own slice maps it.
func TestSendLimitedKeepsUnmappedOwnersOnTheirPath(t *testing.T) {
	limited := error(sendLimitedError{retry: time.Second})
	if !errors.Is(limited, ErrInvalidCommand) || errors.As(limited, new(kernel.TypedFeatureFailureError)) {
		t.Fatal("unjournaled send limit left the invalid-command path")
	}
}

// fakeSendFamilyRows serves one send_families read: each row is one send
// time (nil for a family with none) beside the database time.
type fakeSendFamilyRows struct {
	pgx.Rows
	sent []*time.Time
	now  time.Time
	next int
}

func (r *fakeSendFamilyRows) Next() bool { r.next++; return r.next <= len(r.sent) }
func (r *fakeSendFamilyRows) Scan(dest ...any) error {
	*dest[0].(**time.Time) = r.sent[r.next-1]
	*dest[1].(*time.Time) = r.now
	return nil
}
func (*fakeSendFamilyRows) Err() error { return nil }
func (*fakeSendFamilyRows) Close()     {}

type fakeSendFamilyReader struct{ rows *fakeSendFamilyRows }

func (f fakeSendFamilyReader) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return f.rows, nil
}

// Once the wait has passed, or when the family is gone, a definite refusal
// still reports the least wait, one second, never an outage.
func TestSendRetryAfterReportsTheLeastWaitWhenNoneRemains(t *testing.T) {
	store, original, _ := canonicalAuthenticationSendFixture(t)
	r, _, err := store.originalPreparedSend(t.Context(), original)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := r.continuation.Bindings()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	recent := now.Add(-10 * time.Second)
	for name, c2 := range map[string]struct {
		rows *fakeSendFamilyRows
		want time.Duration
	}{
		"wait passed": {&fakeSendFamilyRows{sent: []*time.Time{&old}, now: now}, time.Second},
		"family gone": {&fakeSendFamilyRows{}, time.Second},
		"interval":    {&fakeSendFamilyRows{sent: []*time.Time{&recent}, now: now}, 0},
	} {
		got, err := store.SendRetryAfter(t.Context(), fakeSendFamilyReader{c2.rows}, c.Scope, r.policy)
		if c2.want == 0 {
			profile, _, _ := r.policy.Bindings()
			c2.want = max(profile.ResendInterval-10*time.Second, time.Second)
		}
		if err != nil || got != c2.want {
			t.Fatal(name, got, c2.want, err)
		}
	}
}

// A password reset family is keyed on the address or number alone, so a
// reset for an absent one charges the registered one's family exactly.
func TestPasswordResetFamilyIgnoresTheSubject(t *testing.T) {
	for _, channel := range []otp.Channel{otp.ChannelEmail, otp.ChannelSMS} {
		if sendFamilySubject(otp.DigestScopeSpec{Purpose: otp.PurposePasswordReset, Channel: channel, SubjectID: "user-a"}) != "" {
			t.Fatal("reset family keyed on its user", channel)
		}
	}
	for _, other := range []otp.DigestScopeSpec{{Purpose: otp.PurposeSignin, Channel: otp.ChannelSMS, SubjectID: "user-a"}, {Purpose: otp.PurposeSignin, Channel: otp.ChannelEmail, SubjectID: "user-a"}} {
		if sendFamilySubject(other) != "user-a" {
			t.Fatal("family subject dropped for", other.Purpose, other.Channel)
		}
	}
}

func TestKernelAllowsTheOTPSendLimitedCodeForPhoneSignup(t *testing.T) {
	if !kernel.OTPSendLimitedOperation(phoneSignupSendOperation()) {
		t.Fatal("kernel refuses the OTP send-limited code for the phone signup send")
	}
}

func TestKernelAllowsTheOTPSendLimitedCodeForPhoneReset(t *testing.T) {
	for _, op := range []identity.FeatureOperation{phoneResetSendOperation(), kernel.PhonePasswordResetSuppressedRequestOperation()} {
		if !kernel.OTPSendLimitedOperation(op) {
			t.Fatal("kernel refuses the OTP send-limited code for a phone reset request", op.SchemaID)
		}
	}
}
