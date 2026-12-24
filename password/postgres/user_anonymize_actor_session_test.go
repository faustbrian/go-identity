package passwordpostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestUserAnonymizeActorKeepsOriginalTOTPFreshness(t *testing.T) {
	verified := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	actor := userAnonymizeActorAdmission{factor: session.MFAAuthenticationSpec{
		FactorID: "test-factor", VerifiedAt: verified, EnrollmentVersion: 3, FactorAuthorityVersion: 8,
	}}
	limit := verified.Add(15 * time.Minute)
	if actor.factorDeadline() != limit || !actor.currentFactorTime(verified) || !actor.currentFactorTime(limit.Add(-time.Nanosecond)) {
		t.Fatal("original TOTP window changed")
	}
	// The database clock stamps VerifiedAt: a lead within the bound is a
	// clock difference, not a future factor.
	if !actor.currentFactorTime(verified.Add(-identity.MaximumStampLead)) {
		t.Fatal("a factor stamped within the maximum lead was refused")
	}
	if actor.currentFactorTime(verified.Add(-identity.MaximumStampLead-time.Nanosecond)) || actor.currentFactorTime(limit) || actor.currentFactorTime(time.Time{}) {
		t.Fatal("future or expired TOTP established current authority")
	}
	if state := actor.factorState(); state.EnrollmentVersion != 3 || state.AuthorityVersion != 8 {
		t.Fatal("the required factor fence lost the original versions")
	}
	if single := (userAnonymizeActorAdmission{}); !single.factorDeadline().IsZero() || !single.currentFactorTime(limit) {
		t.Fatal("the existing single-factor native profile acquired a TOTP expiry")
	}
}
