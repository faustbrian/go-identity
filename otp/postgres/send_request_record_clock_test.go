package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// TestSendRecordsOrderChallengeWithinFlowAcrossClocks validates MFA login
// and email password reset send records whose database-stamped challenge
// precedes or follows the application-stamped browser flow. Within
// identity.MaximumStampLead both directions are valid; a flow stamped further
// ahead of the challenge is refused.
func TestSendRecordsOrderChallengeWithinFlowAcrossClocks(t *testing.T) {
	for _, fixture := range []struct {
		name string
		seed func(*testing.T) (sendRequestRecord, identity.CommandBinding)
	}{
		{"mfa login", func(t *testing.T) (sendRequestRecord, identity.CommandBinding) { return mfaLoginRequestSeed(t) }},
		{"email password reset", emailOTPResetIssuanceRecordFixture},
	} {
		for _, tc := range []struct {
			name  string
			ahead time.Duration
			valid bool
		}{
			{"application 2s ahead", 2 * time.Second, true},
			{"application 100ms behind", -100 * time.Millisecond, true},
			{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
		} {
			t.Run(fixture.name+" "+tc.name, func(t *testing.T) {
				record, binding := fixture.seed(t)
				b, err := record.continuation.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				var flowIssued time.Time
				if mfa, ok := b.Authorization.PreAuthTransaction(); ok {
					f, _ := mfa.Bindings()
					flowIssued = f.Binding.IssuedAt
				} else {
					flow, err := retainedMFAFlow(binding, mfaLoginSendOperation(), record.continuation)
					if err != nil {
						t.Fatal(err)
					}
					f, _ := flow.mfaOriginal.Bindings()
					flowIssued = f.Binding.IssuedAt
				}
				lifetime := record.expiresAt.Sub(record.issuedAt)
				record.issuedAt = flowIssued.Add(-tc.ahead).UTC().Truncate(time.Microsecond)
				record.expiresAt = record.issuedAt.Add(lifetime)
				if err := record.validate(binding); (err == nil) != tc.valid {
					t.Fatal("send record across clocks", tc.ahead, err)
				}
			})
		}
	}
}
