package passwordpostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Linux clocks carry nanoseconds; request intents accept only
// microsecond-exact times, so every signed proof time must be truncated.
func TestReauthenticationProofTimesAreRequestIntentCompatible(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 16, 10, 20, 30, 123456789, time.UTC)
	target := ReauthenticationTarget{Action: "identity.passkey.rename", Purpose: "identity.passkey.rename"}
	tests := []struct {
		name                  string
		lifetime              time.Time
		optional              []time.Time
		wantIssued, wantUntil time.Time
	}{
		{"ttl caps the expiry", now.Add(time.Hour), nil,
			now.Truncate(time.Microsecond), now.Truncate(time.Microsecond).Add(time.Minute)},
		{"session lifetime caps the expiry", now.Add(30*time.Second + 7), nil,
			now.Truncate(time.Microsecond), now.Add(30*time.Second + 7).Truncate(time.Microsecond)},
		{"credential expiry caps the expiry", now.Add(time.Hour), []time.Time{now.Add(10*time.Second + 999)},
			now.Truncate(time.Microsecond), now.Add(10*time.Second + 999).Truncate(time.Microsecond)},
		{"zero optional limits are ignored", now.Add(time.Hour), []time.Time{{}, {}},
			now.Truncate(time.Microsecond), now.Truncate(time.Microsecond).Add(time.Minute)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			issuedAt, until := reauthenticationProofTimes(now, target, time.Minute, test.lifetime, test.optional...)
			if _, err := identity.NewRequestIntent([]identity.FeatureField{
				{Name: "proof.issued-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: issuedAt}},
				{Name: "proof.expires-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: until}},
			}); err != nil {
				t.Fatalf("NewRequestIntent(proof times) error = %v", err)
			}
			if !issuedAt.Equal(test.wantIssued) || !until.Equal(test.wantUntil) {
				t.Fatalf("proof times = %s, %s, want %s, %s", issuedAt, until, test.wantIssued, test.wantUntil)
			}
			if until.After(test.lifetime) {
				t.Fatalf("expiry %s extends past the session lifetime %s", until, test.lifetime)
			}
		})
	}
}

func TestReauthenticationProofTimesKeepUnlinkWholeSeconds(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 16, 10, 20, 30, 123456789, time.UTC)
	target := ReauthenticationTarget{Action: accountUnlinkPrimaryAction, Purpose: "identity.password.verify"}
	issuedAt, until := reauthenticationProofTimes(now, target, time.Minute, now.Add(time.Hour))
	if want := now.Truncate(time.Second); !issuedAt.Equal(want) || !until.Equal(want.Add(time.Minute)) {
		t.Fatalf("unlink proof times = %s, %s, want whole seconds from %s", issuedAt, until, want)
	}
}

func TestReauthenticationProofTimesNeverOutliveAZeroLifetime(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 16, 10, 20, 30, 123456789, time.UTC)
	_, until := reauthenticationProofTimes(now, ReauthenticationTarget{}, time.Minute, time.Time{})
	if until.After(now) {
		t.Fatalf("zero session lifetime produced expiry %s after now", until)
	}
}
