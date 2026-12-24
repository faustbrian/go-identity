package postgres

import (
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// crossClockCapabilityConfig returns config for verifying a callback state
// capability that the database clock stamped: start stamps IssuedAt and
// NotBefore with database time truncated to the second, and the callback
// verifies on the capability service's application clock. Its payload skew
// is at least identity.MaximumStampLead, so a stamp leading that clock within
// the lead verifies. go-capability applies the skew to payload times only,
// never to key activation or retirement. The skew also extends expiry on the
// verifying clock, so every caller must then require
// crossClockCapabilityCurrent.
func crossClockCapabilityConfig(config capability.ServiceConfig) capability.ServiceConfig {
	if config.Skew < identity.MaximumStampLead {
		config.Skew = identity.MaximumStampLead
	}
	return config
}

// crossClockCapabilityCurrent judges a grant verified with
// crossClockCapabilityConfig on the verifying clock at
// identity.DeadlineInstant over its IssuedAt and NotBefore: a stamp beyond
// identity.MaximumStampLead is refused and the expiry is judged no earlier
// than that clock, so the skew never extends it.
func crossClockCapabilityCurrent(config capability.ServiceConfig, grant capability.Grant) bool {
	p := grant.Payload()
	at, err := identity.DeadlineInstant(config.Clock().UTC(), p.IssuedAt, p.NotBefore)
	return err == nil && at.Before(p.ExpiresAt)
}
