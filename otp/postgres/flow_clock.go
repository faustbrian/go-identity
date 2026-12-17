package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// preAuthFlowTimeValid judges a browser pre-auth flow on database time. The
// application clock stamped the flow's IssuedAt, so its not-before belongs to
// that clock and database time decides only the expiry, through
// identity.DeadlineInstant.
func preAuthFlowTimeValid(original session.PreAuthTransaction, database time.Time) bool {
	s, err := original.Bindings()
	if err != nil {
		return false
	}
	at, err := identity.DeadlineInstant(database, s.Binding.IssuedAt)
	return err == nil && original.Check(at, s.Binding, s.Cookie) == nil
}

// mfaLoginSendWithinFlow bounds a login challenge by its original browser
// flow. The database clock stamped the challenge and the application clock
// stamped the flow, so the challenge may not be ordered before the flow on
// two clocks: only a flow stamped more than identity.MaximumStampLead ahead
// of the challenge is refused. The challenge must still end with the flow.
func mfaLoginSendWithinFlow(issuedAt, expiresAt time.Time, flow session.PreAuthTransactionSpec) bool {
	_, err := identity.DeadlineInstant(issuedAt, flow.Binding.IssuedAt)
	return err == nil && !expiresAt.After(flow.Binding.ExpiresAt)
}
