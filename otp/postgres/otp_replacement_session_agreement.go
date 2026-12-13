package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Only the separately selected native issuer and its authenticated original
// enrollment-confirm custody can enter the replacement agreement. Fields alone
// never select acceptance of a revoked session, and malformed replacement
// custody cannot fall back to ordinary active-session admission.
func (p *Contributor) otpReplacementSessionSource(spec identity.FeatureCommandSpec, c nativeCustody, flow nativeFlow) (kernel.OTPReplacementSessionSource, bool, error) {
	zero := kernel.OTPReplacementSessionSource{}
	if p == nil || p.session == nil || !p.session.otpReplacement {
		return zero, false, nil
	}
	if spec.Operation != mfaEnrollmentConfirmationOperation() {
		return zero, false, nil
	}
	b := spec.Binding
	_, recordErr := identity.ParseCommandID(b.RecordID)
	if b.ValidateFor(spec.Operation) != nil || b.UserID == "" || b.AnonymousFlowID != "" || recordErr != nil || b.RecordID == string(b.UserID) ||
		c.authority == nil || c.record.Binding != b || c.record.Operation != spec.Operation || c.record.Attempt.Mode != otp.AttemptModeConsume ||
		flow.session == (session.Session{}) || flow.preauth != (session.PreAuthTransaction{}) || flow.mfaOriginal != (session.PreAuthTransaction{}) || flow.firstPassword != (otp.OTPFirstPasswordBinding{}) {
		return zero, true, ErrInvalidCommand
	}
	var parent, purpose, channel string
	for _, field := range spec.Fields {
		var value *string
		switch field.Name {
		case "factor.parent-command":
			value = &parent
		case "factor.parent-purpose":
			value = &purpose
		case "factor.otp.channel":
			value = &channel
		default:
			continue
		}
		if field.Value.Kind != identity.FeatureText || field.Value.Text == "" || *value != "" {
			return zero, true, ErrInvalidCommand
		}
		*value = field.Value.Text
	}
	parentID, err := identity.ParseCommandID(parent)
	if err != nil || parentID == b.CommandID || parent == b.RecordID || purpose != "identity.mfa.factor-update" || channel != "email" {
		return zero, true, ErrInvalidCommand
	}
	continuation, err := c.record.Attempt.Continuation.Bindings()
	if err != nil || continuation.Scope.TenantID != string(b.TenantID) || continuation.Scope.SubjectID != string(b.UserID) || continuation.Scope.TargetID != b.RecordID || continuation.Scope.Purpose != otp.PurposeMFA || continuation.Scope.Channel != otp.ChannelEmail {
		return zero, true, ErrInvalidCommand
	}
	original, ok := continuation.Authorization.AuthenticatedSession()
	if !ok {
		return zero, true, ErrInvalidCommand
	}
	retained, err := sessionpg.MFAOTPReplacementSessionSource(original)
	if err != nil {
		return zero, true, err
	}
	source, err := sessionpg.MFAOTPReplacementSessionSource(flow.session)
	if err != nil || source != retained {
		return zero, true, ErrInvalidCommand
	}
	return source, true, nil
}

func (p *Contributor) checkOTPConsumingFlow(ctx context.Context, w kernel.OTPApplyWork, b kernel.OTPReservationBinding, spec identity.FeatureCommandSpec, c nativeCustody, flow nativeFlow) error {
	source, replacement, err := p.otpReplacementSessionSource(spec, c, flow)
	if err != nil {
		return err
	}
	if !replacement {
		return requireNativeFlow(ctx, w, p, flow, &sessionpg.PreAuthUse{Command: b.Command, Fingerprint: b.Fingerprint, Generation: b.Generation})
	}
	phase, evidence, err := w.OTPReplacementSessionDisposition(ctx, p, source)
	if err != nil {
		return err
	}
	switch phase {
	case kernel.OTPReplacementSessionInitialActiveRequired:
		if err := requireNativeFlow(ctx, w, p, flow, nil); err != nil {
			return err
		}
		return w.AdmitOTPReplacementSession(ctx, p, source)
	case kernel.OTPReplacementSessionSameWorkDisposed:
		// The kernel proves only agreement in this invocation. Native persisted
		// disposition must be read through this exact protected OTP handle.
		return sessionpg.RequireMFAOTPReplacementSessionDisposition(ctx, w, p.session.store, spec, flow.session, evidence)
	default:
		return ErrInvalidCommand
	}
}

func (p *Contributor) finalizeOTPConsumingFlow(ctx context.Context, w kernel.OTPFinalizeWork, b kernel.OTPReservationBinding, spec identity.FeatureCommandSpec, c nativeCustody, flow nativeFlow) error {
	source, replacement, err := p.otpReplacementSessionSource(spec, c, flow)
	if err != nil {
		return err
	}
	if !replacement {
		return requireNativeFlow(ctx, w, p, flow, &sessionpg.PreAuthUse{Command: b.Command, Fingerprint: b.Fingerprint, Generation: b.Generation})
	}
	evidence, err := w.RequireOTPReplacementSessionDisposition(ctx, p, source)
	if err != nil {
		return err
	}
	return sessionpg.RequireMFAOTPReplacementSessionDisposition(ctx, w, p.session.store, spec, flow.session, evidence)
}
