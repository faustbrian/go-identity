package risk

import "time"

// PrepareRequiredPasswordChange selects only the sessionless, change-only
// capability arm of identity.password.change. The native owner supplies the
// authenticated original grant ID and user plus trusted network. It replaces
// only the ordinary session dimension with capability; tenant/user/network
// limits, windows, evidence lifetime and ReserveWithCommand remain unchanged.
// Default Prepare still requires a genuine ordinary session. This pure bounded
// projection neither authenticates the capability nor allows a password change.
func (p CommandCounterPolicy) PrepareRequiredPasswordChange(scope Context, subject Subject, capabilityID string, at time.Time) (CounterCommand, error) {
	return p.prepareCapabilityCounter(scope, subject, capabilityID, at, "identity.password.change")
}

// ValidateRequiredPasswordChange preserves original counter scope, grant and
// exclusive evidence deadline without renewing any observation. Current proof,
// browser, credential generation and atomic allowance remain native owner checks.
func (p CommandCounterPolicy) ValidateRequiredPasswordChange(command CounterCommand, scope Context, subject Subject, capabilityID string, at time.Time) error {
	return p.validateCapabilityCounter(command, scope, subject, capabilityID, at, "identity.password.change")
}
