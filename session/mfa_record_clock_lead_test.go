package session

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// A TOTP or recovery-code completion stamps VerifiedAt, IssuedAt and
// LastActivityAt on database time, while the password primary proof and the
// continuation deadline come from the application clock. With the database
// trailing the application, the proof leads VerifiedAt and the deadline lies
// more than five minutes after it. Both are admitted within
// identity.MaximumStampLead and refused beyond it.
func TestPasswordMFARecordAdmitsApplicationStampsLeadingTheFactor(t *testing.T) {
	for _, method := range []string{"totp", "recovery-code"} {
		for _, tc := range []struct {
			name     string
			lead     time.Duration
			admitted bool
		}{
			{"database trails by 100ms", 100 * time.Millisecond, true},
			{"database trails by 2s", 2 * time.Second, true},
			{"database trails by the maximum lead", identity.MaximumStampLead, true},
			{"database trails beyond the maximum lead", identity.MaximumStampLead + time.Millisecond, false},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				spec, factor := passwordMFARecordFixture(t)
				p, _ := factor.Bindings()
				if method == "recovery-code" {
					p.Method, p.RecoverySetID, p.RecoverySetVersion = method, "BwcHBwcHBwcHBwcHBwcHBw", 2
				}
				// The proof is stamped lead after VerifiedAt; the continuation
				// deadline lies five minutes plus lead after it.
				spec.Authentication.Proof.IssuedAt = p.VerifiedAt.Add(tc.lead)
				spec.Authentication.Proof.ExpiresAt = p.VerifiedAt.Add(10 * time.Minute)
				p.ValidUntil = p.VerifiedAt.Add(5*time.Minute + tc.lead)
				metadata, err := NewMFAAuthentication(p)
				if err == nil {
					_, err = NewSessionWithPasswordMFA(spec, metadata)
				}
				if tc.admitted && err != nil {
					t.Fatal("record within the maximum stamp lead refused", err)
				}
				if !tc.admitted && err == nil {
					t.Fatal("record beyond the maximum stamp lead admitted")
				}
			})
		}
	}
}
