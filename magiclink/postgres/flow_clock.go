package magiclinkpostgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// browserInstant returns the instant at which a database-time check judges
// the application-stamped browser flow. Not-before belongs to the stamping
// clock; database time decides the expiry through
// PreAuthTransaction.DeadlineInstant, which refuses a stamp more than
// identity.MaximumStampLead ahead of it. The risk admission is not included:
// CheckAt judges it from the original database reading, so the instant is
// never fed into a second DeadlineInstant.
func browserInstant(database time.Time, flow session.PreAuthTransaction) (time.Time, error) {
	at, err := flow.DeadlineInstant(database)
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	return at, nil
}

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
// the flow, both in whole seconds here, so the two are not ordered across
// clocks: only a flow stamped more than identity.MaximumStampLead ahead of
// the grant is refused.
func grantIssuedWithinFlow(grantIssued, flowIssued time.Time) bool {
	_, err := identity.DeadlineInstant(grantIssued, flowIssued.UTC().Truncate(time.Second))
	return err == nil
}
