package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func emailVerificationHistoryEnabled(w Work) bool {
	return w.state != nil && w.state.execution != nil && w.state.execution.coordinator != nil && w.state.execution.coordinator.trackEmailVerificationHistory
}

// Coverage begins only with the actual native user insert, never by observing
// an older user's current identifiers. Every writer in the selected cohort
// must use the same tracking configuration, as for lifecycle positions.
func startEmailVerificationHistory(ctx context.Context, w Work, tenant identity.TenantID, user identity.UserID) error {
	if !emailVerificationHistoryEnabled(w) {
		return nil
	}
	if !privacyExportLifecycleTrackingEnabled(w) {
		return w.fail(ctx, identity.InvalidInputError{Field: "email_verification_history_tracking"})
	}
	count, err := w.Exec(ctx, `INSERT INTO identity.email_verification_tracking(tenant_id,user_id,command_id) VALUES($1,$2,$3)`, string(tenant), string(user), string(w.state.binding.CommandID))
	if err != nil {
		return err
	}
	if count != 1 {
		return w.fail(ctx, identity.UnavailableError{})
	}
	return nil
}

// This private hook accepts only the native writer's already validated result.
// No email value, OTP, policy callback or provider evidence crosses this seam.
// Untracked older subjects keep their ordinary mutation behavior but never
// gain a complete-history marker or become eligible for the selected export.
func recordEmailVerificationHistory(ctx context.Context, w Work, tenant identity.TenantID, user identity.UserID, identifier identity.Identifier, verification identity.Verification, removed bool, at time.Time) error {
	if identifier.Kind != identity.IdentifierEmail || !emailVerificationHistoryEnabled(w) {
		return nil
	}
	if identifier.UserID != user || verification.IdentifierID != identifier.ID || verification.Version == 0 || !postgresExactTime(at) {
		return w.fail(ctx, invalidWork())
	}
	var verifiedAt any
	if !verification.VerifiedAt.IsZero() {
		verifiedAt = verification.VerifiedAt
	}
	_, err := w.Exec(ctx, `INSERT INTO identity.email_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at)
 SELECT tenant_id,user_id,$3,$4,$5::numeric,$6::numeric,$7,$8,$9,$10
 FROM identity.email_verification_tracking WHERE tenant_id=$1 AND user_id=$2`,
		string(tenant), string(user), string(identifier.ID), string(w.state.binding.CommandID), identifier.Version, verification.Version, int16(verification.State), removed, at, verifiedAt)
	return err
}

// These native creation statements persist an already verified email at
// identifier/verification version one. Record precisely those stored facts,
// without importing provider claims or retaining the address itself.
func recordInitiallyVerifiedEmailHistory(ctx context.Context, w Work, tenant identity.TenantID, user identity.UserID, id identity.IdentifierID, at time.Time) error {
	identifier := identity.Identifier{ID: id, UserID: user, Kind: identity.IdentifierEmail, Version: 1}
	verification := identity.Verification{IdentifierID: id, State: identity.VerificationVerified, Version: 1, VerifiedAt: at}
	return recordEmailVerificationHistory(ctx, w, tenant, user, identifier, verification, false, at)
}

func recordConfirmedRegistrationEmailHistory(ctx context.Context, w Work, id identity.IdentifierID, mutation identity.IdentifierMutation, at time.Time) error {
	if !emailVerificationHistoryEnabled(w) {
		return nil
	}
	for index, identifier := range mutation.State.Identifiers {
		if identifier.ID == id {
			return recordEmailVerificationHistory(ctx, w, mutation.State.User.TenantID, mutation.State.User.ID, identifier, mutation.State.Verifications[index], false, at)
		}
	}
	return w.fail(ctx, invalidWork())
}
