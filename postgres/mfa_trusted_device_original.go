package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func mfaTrustedDeviceCommand(command identity.Command) bool {
	spec, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	_, session := command.SessionToken()
	return ok && cookie && !code && !recovery && !session && spec.Operation.OperationID == "identity.mfa.trusted-device-use" && mfaCompletionOperation(spec.Operation)
}

// QueryMFATrustedDeviceCommand compares original cookie and keyed device intent
// against the sole journal under its retained key and current query policy.
// Mutable device/continuation state is not replay authority. This metadata-only
// read never authenticates, generates, takes over or reveals either credential.
func (c *Coordinator) QueryMFATrustedDeviceCommand(ctx context.Context, command identity.Command, caller authorization.DecisionContext) (identity.CommandResult, bool, error) {
	return c.queryMFACommand(ctx, command, caller, "identity.mfa.trusted-device-use")
}

// PrepareMFATrustedDeviceFeaturePlanWithOriginal freezes the exact native
// cookie-only completion while retaining original caller intent as journal
// identity. Only the six validated protected-counter fields may be added before
// generation; original device commitments, cookie and other fields stay exact.
// It performs no IO, risk evaluation, consumption, generation or issuance.
func (c *Coordinator) PrepareMFATrustedDeviceFeaturePlanWithOriginal(original, prepared identity.Command, declaration CommandPlan) (CommandPlan, error) {
	if !mfaTrustedDeviceCommand(original) || !mfaTrustedDeviceCommand(prepared) {
		return CommandPlan{}, invalidPlan()
	}
	return c.prepareMFAFeaturePlanWithOriginal(original, prepared, declaration, "identity.mfa.trusted-device-use")
}

// ExecutePreparedMFATrustedDeviceFeature uses the existing native preparation
// journal and exact original/prepared pair. Retained output may restore only
// original metadata, never regenerate or recover a bearer. The real owners
// recheck current primary/browser/device/risk and consume the original child
// atomically with the sole replacement session; terminal replays reveal nothing.
func (c *Coordinator) ExecutePreparedMFATrustedDeviceFeature(ctx context.Context, original, prepared identity.Command, declaration CommandPlan) (identity.CommandResult, error) {
	spec, ok := prepared.Feature()
	if !ok || !mfaTrustedDeviceCommand(original) || !mfaTrustedDeviceCommand(prepared) || !validMFACompletionPlan(spec.Binding, declaration) {
		return identity.CommandResult{}, invalidPreparation()
	}
	return c.executePreparedFeature(ctx, &original, prepared, declaration)
}
