package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// preAuthFlowTimeValid judges a browser pre-auth flow on database time. The
// application clock stamped the flow's IssuedAt, so the flow is checked at
// identity.DeadlineInstant(database, IssuedAt): a flow stamped up to
// identity.MaximumStampLead ahead of database time is admitted, one further
// ahead is refused, and its expiry is decided no earlier than database time.
func preAuthFlowTimeValid(original session.PreAuthTransaction, database time.Time) bool {
	s, err := original.Bindings()
	if err != nil {
		return false
	}
	at, err := identity.DeadlineInstant(database, s.Binding.IssuedAt)
	return err == nil && original.Check(at, s.Binding, s.Cookie) == nil
}

// stampedWithinFlow reports whether a database-stamped challenge may follow
// its application-stamped flow. The two stamps come from different clocks, so
// the challenge is not ordered after the flow exactly: only a flow stamped
// more than identity.MaximumStampLead after the challenge is refused.
func stampedWithinFlow(issuedAt, flowIssuedAt time.Time) bool {
	_, err := identity.DeadlineInstant(issuedAt, flowIssuedAt)
	return err == nil
}
