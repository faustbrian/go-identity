package session

import "testing"

// A verified password comparison retained for MFA is non-final: dropping its
// completed factor must not reconstruct a usable session in memory, as the
// stored session constraint already refuses.
func TestPasswordMFAPrimaryWithoutFactorIsNotASession(t *testing.T) {
	spec, factor := passwordMFARecordFixture(t)
	if _, err := NewSession(spec); err == nil {
		t.Fatal("password MFA primary reconstructed without its factor")
	}
	if _, err := NewSessionWithPasswordMFA(spec, factor); err != nil {
		t.Fatal("password MFA primary with its factor refused", err)
	}
	spec.Authentication.Proof.Purpose = "session-issue"
	if _, err := NewSession(spec); err != nil {
		t.Fatal("ordinary password session refused", err)
	}
}
