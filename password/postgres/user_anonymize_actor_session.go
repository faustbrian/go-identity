package passwordpostgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const userAnonymizeActorTOTPMaxAge = 15 * time.Minute

type userAnonymizeActorAdmission struct {
	directory  kernel.DirectoryAuthorityAdmission
	credential kernel.CredentialAdmission
	policy     kernel.UserAuthorizationAdmission
	factor     session.MFAAuthenticationSpec
}

// Select from the native original record. Completed TOTP sessions do not
// fall back to single-factor admission and must fence their original factor
// under both the password-proof issuance Work and the anonymization Work.
func originalUserAnonymizeActor(profile sessionpg.IdentifierAdmissionConfig, original session.Session, binding identity.CommandBinding) (userAnonymizeActorAdmission, error) {
	if original.MFAAuthentication() == (session.MFAAuthentication{}) {
		d, c, a, err := sessionpg.OriginalSessionAdmission(profile, original, binding)
		return userAnonymizeActorAdmission{directory: d, credential: c, policy: a}, err
	}
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return userAnonymizeActorAdmission{}, identity.ForbiddenError{}
	}
	d, c, a, err := sessionpg.OriginalMFAPasswordSessionAdmission(profile, original, binding)
	if err != nil {
		return userAnonymizeActorAdmission{}, err
	}
	return userAnonymizeActorAdmission{directory: d, credential: c, policy: a, factor: factor}, nil
}

func (a userAnonymizeActorAdmission) factorState() mfapg.TOTPSessionFactorState {
	return mfapg.TOTPSessionFactorState{EnrollmentVersion: a.factor.EnrollmentVersion, AuthorityVersion: a.factor.FactorAuthorityVersion}
}

func (a userAnonymizeActorAdmission) factorDeadline() time.Time {
	if a.factor.FactorID == "" {
		return time.Time{}
	}
	return a.factor.VerifiedAt.Add(userAnonymizeActorTOTPMaxAge)
}

// currentFactorTime judges the TOTP factor on the application clock. The
// database clock stamps the factor's VerifiedAt, so it may lead now by at most
// identity.MaximumStampLead; its deadline is judged no earlier than now.
func (a userAnonymizeActorAdmission) currentFactorTime(now time.Time) bool {
	if a.factor.FactorID == "" {
		return true
	}
	at, err := identity.DeadlineInstant(now, a.factor.VerifiedAt)
	return err == nil && at.Before(a.factorDeadline())
}
