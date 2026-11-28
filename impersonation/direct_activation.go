package impersonation

// ActivateWithoutApproval creates immutable active-version-one metadata only
// for a request explicitly bound to NewPolicyWithoutApproval. No pending grant
// or approval decision is fabricated. ExpectedVersion and Approval must be zero:
// direct activation has neither a predecessor nor approval evidence.
//
// This pure operation authenticates nobody, issues no credential and performs no
// I/O. Adapters must authenticate the original ordinary actor with current recent
// authentication and CSRF, authorize the exact actor/target/scope, revalidate the
// selected policy and target eligibility, prohibit recursive impersonation, and
// atomically create one winner with required effects and keyed recovery. Every
// use requires authoritative online grant/version/revocation and current access
// checks. Parent lineage must come from the original still-valid ordinary session.
//
// ErrInvalidInput rejects malformed request, grant, parent, actor or trusted time
// data. ErrConflict rejects a positive-approval policy, supplied predecessor or
// approval, or mismatched actor, target or policy. ErrExpired rejects an expired
// parent at its exclusive boundary. All failures return zero results. UTC output
// times omit monotonic data; grant and session expiry are bounded by the requested
// duration and parent's effective expiry, without an approval deadline.
func ActivateWithoutApproval(request Request, input ActivationInput) (Grant, ActiveSession, error) {
	if request.input.Actor.user == "" || !validGrantID(input.GrantID) || input.Actor.user == "" || !validParentSessionID(input.ParentSessionID) || input.ParentSessionVersion == 0 || input.ParentExpiresAt.IsZero() || input.At.IsZero() {
		return Grant{}, ActiveSession{}, ErrInvalidInput
	}
	if !request.Policy().AllowsDirectActivation() || input.ExpectedVersion != 0 || input.Approval != (Approval{}) {
		return Grant{}, ActiveSession{}, ErrConflict
	}
	if input.Actor != request.Actor() || input.CurrentTarget != request.Target() || input.CurrentPolicy != request.Policy() {
		return Grant{}, ActiveSession{}, ErrConflict
	}
	if !input.At.Before(input.ParentExpiresAt) {
		return Grant{}, ActiveSession{}, ErrExpired
	}

	grant := Grant{id: input.GrantID, request: request, requestedAt: input.At.Round(0).UTC()}
	active, session := activationMetadata(grant, input)
	active.expiresAt = session.bindings.ExpiresAt
	return active, session, nil
}
