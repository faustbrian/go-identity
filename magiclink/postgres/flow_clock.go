package magiclinkpostgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// grantInstant returns the instant at which an application-clock check
// judges a magic-link grant the database clock stamped. A grant stamped up
// to identity.MaximumStampLead ahead of the application clock is judged at
// its stamp; a later stamp is refused. Deadlines are never judged earlier
// than the application clock.
func grantInstant(application, issued time.Time) (time.Time, error) {
	at, err := identity.DeadlineInstant(application, issued)
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	return at, nil
}

// grantIssuedWithinFlow bounds a grant by the browser flow it was requested
// in. The database clock stamped the grant and the application clock stamped
// the flow (compared in whole seconds), so the two are not ordered exactly
// across clocks: only a flow stamped more than identity.MaximumStampLead
// ahead of the grant is refused.
func grantIssuedWithinFlow(grantIssued, flowIssued time.Time) bool {
	_, err := identity.DeadlineInstant(grantIssued, flowIssued.UTC().Truncate(time.Second))
	return err == nil
}

// grantClock reads the clock the capability issuer verifies grants with
// (Issuer.Crypto.Clock), so the grant checks after ReadMagicLinkOrigin and
// delivery verification judge on the same configured clock as the issuer.
func (s *RequestService) grantClock() time.Time {
	return s.config().Issuer.Crypto.Clock().UTC()
}
