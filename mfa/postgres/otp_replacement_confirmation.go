package mfapostgres

import (
	"context"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireOTPReplacementSessionDisposition fences the actual native OTP
// confirmation callback after successor activation in the same Work. It grants
// neither code comparison nor session authority to a consumer-built contributor.
// The session owner calls this before applying/checking its own effects; it
// opens no transaction and must propagate errors. Historical recovery uses the
// retained session-effect receipt, never this live-state fence.
func RequireOTPReplacementSessionDisposition(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	p, ok := owner.(*totpURIPhase)
	if ctx == nil || !ok || p == nil || p.otpConfirmation == nil || !p.applied || !p.activated || p.pending == nil || p.pending.Replacement == nil || p.pending.Replacement.OTPReplacement == nil || p.otpPlan == nil || c != p.generatedOTP {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	if err := p.checkOTPReplacementPredecessor(ctx, w, true); err != nil {
		return err
	}
	return p.checkOTPConfirmationState(ctx, w, true)
}

// RequireOTPReplacementEnrollment admits only the actual native replacement
// send/confirmation participant while its predecessor and original session
// remain active. The selected OTP issuer calls it in its borrowed feature Work;
// it grants no consuming-OTP callback, code comparison or post-retirement lease.
// Both the opaque command and retained parent/session/factor/proof lineage must
// match. Apply and final feature checks are permitted; other phases deny.
func RequireOTPReplacementEnrollment(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	p, ok := owner.(*totpURIPhase)
	if ctx == nil || !ok || p == nil || p.activated || p.primary == nil || p.pending == nil || p.pending.Replacement == nil || p.pending.Replacement.OTPReplacement == nil || p.otpReplacementConfiguration() == nil {
		return identity.ForbiddenError{}
	}
	sending := p.send != nil && p.otpConfirmation == nil && c == p.command
	confirming := p.otpConfirmation != nil && p.send == nil && p.otpPlan != nil && c == p.generatedOTP
	if !sending && !confirming {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	if err := p.checkOTPReplacementPredecessor(ctx, w, false); err != nil {
		return err
	}
	if sending {
		return p.checkOTPSendState(ctx, w, p.applied)
	}
	return p.checkOTPConfirmationState(ctx, w, false)
}

// Every continuation fences the immutable original proof-use and successor
// creation lineage. Current labels/versions cannot silently authorize a stale
// ceremony after another management change or account-policy transition.
func (p *totpURIPhase) checkOTPReplacementPredecessor(ctx context.Context, w kernel.Work, retired bool) error {
	in := p.pending.Replacement
	if in == nil || in.OTPReplacement == nil {
		return invalidAuthority()
	}
	b, m := in.Binding, in.OTPReplacement
	rows, err := w.Query(ctx, `SELECT p.row_version::text,p.label,p.state,a.version::text,a.active_factors,
NOT EXISTS(SELECT 1 FROM identity_mfa.recovery_sets q WHERE q.tenant_id=p.tenant_id AND q.user_id=p.user_id AND q.factor_id=p.factor_id AND q.factor_method='otp' AND q.state<>3)
FROM identity_mfa.otp_factors p JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
JOIN identity_mfa.otp_factors n ON n.tenant_id=p.tenant_id AND n.user_id=p.user_id AND n.replaces_factor_id=p.factor_id AND n.replaces_version=$6::numeric+1
JOIN identity_mfa.otp_factor_update_effects e ON e.tenant_id=n.tenant_id AND e.user_id=n.user_id AND e.command_id=n.created_command_id AND e.replacement_factor_id=n.factor_id AND e.factor_id=p.factor_id AND e.action=3 AND e.purpose=n.created_purpose
JOIN identity_mfa.otp_factor_verifications v ON v.tenant_id=e.tenant_id AND v.user_id=e.user_id AND v.proof_id=e.proof_id AND v.used_command_id=e.command_id AND v.used_purpose=e.purpose
WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.factor_id=$3 AND n.factor_id=$4 AND n.created_command_id=$5 AND n.created_purpose='identity.mfa.factor-update'
AND e.before_version=$6::numeric AND e.after_version=n.replaces_version AND e.before_authority=$7::numeric AND e.after_authority=e.before_authority AND v.proof_id=$8 AND p.enrollment_version=$9::numeric FOR UPDATE OF p`, string(b.TenantID), string(b.UserID), string(in.Before.ID), m.FactorID, mustReplacementCommandBytes(b.CommandID), strconv.FormatUint(in.Before.Version, 10), strconv.FormatUint(m.AuthorityVersion, 10), string(in.Record.Original.Proof.Proof.ID), strconv.FormatUint(in.Record.Original.CredentialVersion, 10))
	if err != nil {
		return err
	}
	var version, label, authority string
	var state int16
	var count int32
	var oldCodesRetired bool
	ok := rows.Next() && rows.Scan(&version, &label, &state, &authority, &count, &oldCodesRetired) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !ok {
		return identity.ForbiddenError{}
	}
	currentVersion, parseErr := strconv.ParseUint(version, 10, 64)
	if parseErr != nil || version != strconv.FormatUint(currentVersion, 10) || currentVersion < in.Before.Version+1 || currentVersion == math.MaxUint64 {
		return identity.ForbiddenError{}
	}
	expectedState, expectedVersion, expectedAuthority := int16(2), currentVersion, m.AuthorityVersion
	if retired {
		expectedState = 3
		expectedVersion = p.predecessorRowVersion + 1
		expectedAuthority++
	}
	if state != expectedState || version != strconv.FormatUint(expectedVersion, 10) || label != in.Before.Label || authority != strconv.FormatUint(expectedAuthority, 10) || count != 1 || retired && !oldCodesRetired {
		return identity.ForbiddenError{}
	}
	if !retired {
		// Active OTP sending/verification advances the predecessor row without
		// changing factor authority. Preserve the immutable creation receipt and
		// retire against this invocation's current locked CAS, as TOTP does.
		p.predecessorRowVersion = expectedVersion
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if now.Before(in.CreatedAt) || !now.Before(*in.ReplacementUntil) || !now.Before(m.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *totpURIPhase) checkOTPReplacementContinuation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.activated {
		if err := p.otpReplacementConfiguration().Sessions.Check(ctx, w, p, c); err != nil {
			return err
		}
		return p.checkOTPReplacementPredecessor(ctx, w, true)
	}
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	return p.checkOTPReplacementPredecessor(ctx, w, false)
}

func (p *totpURIPhase) retireOTPReplacementPredecessor(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.checkOTPReplacementPredecessor(ctx, w, false); err != nil {
		return err
	}
	in := p.pending.Replacement
	b := in.Binding
	if p.predecessorRowVersion == 0 || p.predecessorRowVersion == math.MaxUint64 {
		return invalidAuthority()
	}
	n, err := w.Exec(ctx, `UPDATE identity_mfa.otp_factors SET state=3,identifier_id=NULL,identifier_version=NULL,verification_version=NULL,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=2 AND row_version=$4::numeric`, string(b.TenantID), string(b.UserID), string(in.Before.ID), strconv.FormatUint(p.predecessorRowVersion, 10))
	if err != nil || n != 1 {
		return replacementWriteError(err)
	}
	_, err = w.Exec(ctx, `UPDATE identity_mfa.recovery_sets SET state=3,row_version=row_version+1 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND factor_method='otp' AND state<>3`, string(b.TenantID), string(b.UserID), string(in.Before.ID))
	return err
}
