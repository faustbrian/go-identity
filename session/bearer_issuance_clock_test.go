package session

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The bearer source session may have been stamped on another clock than the
// issuing host's; it is judged at its judging instant, within the lead.
func TestBearerIssuanceSourceDeadlineJudgesStampsThroughTheBoundedLead(t *testing.T) {
	spec, _ := passwordMFARecordFixture(t)
	spec.Authentication.Proof.Purpose = "session-issue"
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = OptionalAuthorityBinding{}
	if spec.Authority, err = NewAuthoritySnapshot(vector); err != nil {
		t.Fatal(err)
	}
	source, err := NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		now   time.Time
		valid bool
	}{
		{"issuer trails the stamp by 2s", spec.IssuedAt.Add(-2 * time.Second), true},
		{"issuer trails beyond the maximum lead", spec.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"issuer after the stamp", spec.IssuedAt.Add(time.Second), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := bearerIssuanceSourceDeadline(source, tc.now); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
}
