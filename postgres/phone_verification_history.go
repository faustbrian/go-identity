package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func phoneVerificationHistoryEnabled(w Work) bool {
	return w.state != nil && w.state.execution != nil && w.state.execution.coordinator != nil && w.state.execution.coordinator.trackPhoneVerificationHistory
}

// Coverage begins only with the actual native user insert, never by observing
// an older user's current identifiers. Every writer in the selected cohort
// must use the same tracking configuration, as for lifecycle positions.
func startPhoneVerificationHistory(ctx context.Context, w Work, tenant identity.TenantID, user identity.UserID) error {
	if !phoneVerificationHistoryEnabled(w) {
		return nil
	}
	if !privacyExportLifecycleTrackingEnabled(w) {
		return w.fail(ctx, identity.InvalidInputError{Field: "phone_verification_history_tracking"})
	}
	count, err := w.Exec(ctx, `INSERT INTO identity.phone_verification_tracking(tenant_id,user_id,command_id) VALUES($1,$2,$3)`, string(tenant), string(user), string(w.state.binding.CommandID))
	if err != nil {
		return err
	}
	if count != 1 {
		return w.fail(ctx, identity.UnavailableError{})
	}
	return nil
}

// This private hook accepts only the native writer's already validated result.
// No phone value, OTP, policy callback or provider evidence crosses this seam.
// Untracked older subjects keep their ordinary mutation behavior but never
// gain a complete-history marker or become eligible for the selected export.
func recordPhoneVerificationHistory(ctx context.Context, w Work, tenant identity.TenantID, user identity.UserID, identifier identity.Identifier, verification identity.Verification, removed bool, at time.Time) error {
	if identifier.Kind != identity.IdentifierPhone || !phoneVerificationHistoryEnabled(w) {
		return nil
	}
	if identifier.UserID != user || verification.IdentifierID != identifier.ID || verification.Version == 0 || !postgresExactTime(at) {
		return w.fail(ctx, invalidWork())
	}
	var verifiedAt any
	if !verification.VerifiedAt.IsZero() {
		verifiedAt = verification.VerifiedAt
	}
	_, err := w.Exec(ctx, `INSERT INTO identity.phone_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at)
 SELECT tenant_id,user_id,$3,$4,$5::numeric,$6::numeric,$7,$8,$9,$10
 FROM identity.phone_verification_tracking WHERE tenant_id=$1 AND user_id=$2`,
		string(tenant), string(user), string(identifier.ID), string(w.state.binding.CommandID), identifier.Version, verification.Version, int16(verification.State), removed, at, verifiedAt)
	return err
}
