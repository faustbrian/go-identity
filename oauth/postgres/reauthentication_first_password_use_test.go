package postgres

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestReauthenticationFirstPasswordCurrentAuthorityKeepsOriginalLimits(t *testing.T) {
	issued := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	proof := auth.ReauthenticationProof{Proof: auth.Proof{IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}}
	for _, test := range []struct {
		name             string
		observedAt, now  time.Duration
		configuredMaxAge time.Duration
		admit            bool
	}{
		{"initial observation", 5 * time.Second, 5 * time.Second, time.Minute, true},
		{"before observation expires", 5 * time.Second, 25*time.Second - time.Nanosecond, time.Minute, true},
		{"exact observation expiration", 5 * time.Second, 25 * time.Second, time.Minute, false},
		{"clock before observation", 5 * time.Second, 5*time.Second - time.Nanosecond, time.Minute, false},
		// The proof's IssuedAt is admitted on the application clock, so database
		// time may trail it by up to identity.MaximumStampLead.
		{"clock trails proof issuance within the lead", -2 * time.Second, -time.Nanosecond, time.Minute, true},
		{"clock trails proof issuance beyond the lead", -10 * time.Second, -identity.MaximumStampLead - time.Nanosecond, time.Minute, false},
		{"exact maximum proof age", 5 * time.Second, 10 * time.Second, 10 * time.Second, false},
		{"signed expiry despite recent observation", 59 * time.Second, time.Minute, 2 * time.Minute, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := currentOAuthFirstPasswordAuthority(proof, issued.Add(test.observedAt), issued.Add(test.now), test.configuredMaxAge); got != test.admit {
				t.Fatalf("current authority = %v, want %v", got, test.admit)
			}
		})
	}
}
