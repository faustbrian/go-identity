package anonymouspostgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// stampedAhead reports whether stamp, written on another clock, leads now
// further than identity.MaximumStampLead allows, or either time is zero.
func stampedAhead(now, stamp time.Time) bool {
	_, err := identity.DeadlineInstant(now, stamp)
	return err != nil
}
