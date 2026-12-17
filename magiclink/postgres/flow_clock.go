package magiclinkpostgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// browserInstant returns the instant at which a database-time check judges
// the application-stamped browser flow and any further application stamps,
// such as a risk admission scope. Not-before belongs to the stamping clock;
// database time decides the deadlines through identity.DeadlineInstant, which
// refuses a stamp more than identity.MaximumStampLead ahead of it.
func browserInstant(database time.Time, flow session.PreAuthTransaction, stamps ...time.Time) (time.Time, error) {
	f, err := flow.Bindings()
	if err != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	all := make([]time.Time, 0, len(stamps)+1)
	all = append(all, f.Binding.IssuedAt)
	all = append(all, stamps...)
	at, err := identity.DeadlineInstant(database, all...)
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
