package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RestoreReplacementForOTPSend restores only the original active-session
// snapshot authenticated by MFA's committed factor-update parent. The assigned
// command belongs to native request-key admission. No enable provenance, fresh
// authentication or renewed original deadline is created. Current authority
// still requires ReadCurrent and the protected continuation Work.
func (s *PasswordActiveTOTPPrimarySource) RestoreReplacementForOTPSend(ctx context.Context, r mfa.OtpSendRequest, assigned identity.CommandID, sealed []byte, ceiling time.Time) (mfapg.TOTPReplacementPrimary, error) {
	if ctx == nil || s == nil || s.sessions == nil || r.Enrollment == nil || r.Validate() != nil || len(sealed) < 1 || len(sealed) > 32768 {
		return nil, session.ErrInvalidSessionCommand
	}
	if _, err := identity.ParseCommandID(string(assigned)); err != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	return s.restoreReplacement(ctx, activeSessionRequest{TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), CommandID: assigned, OperationID: "identity.mfa.otp-send", Session: r.Enrollment.Session, CSRFToken: r.Enrollment.CSRFToken}, sealed, ceiling)
}

// RestoreReplacementForOTPConfirmation retains the same original replacement
// custody for exact OTP enrollment confirmation, not login or active step-up.
// MFA authenticates the parent snapshot and original replacement ceiling before
// calling. Restoration performs no IO, factor verification or deadline renewal.
func (s *PasswordActiveTOTPPrimarySource) RestoreReplacementForOTPConfirmation(ctx context.Context, r mfa.OtpVerifyRequest, sealed []byte, ceiling time.Time) (mfapg.TOTPReplacementPrimary, error) {
	if ctx == nil || s == nil || s.sessions == nil || r.Enrollment == nil || r.Validate() != nil || len(sealed) < 1 || len(sealed) > 32768 {
		return nil, session.ErrInvalidSessionCommand
	}
	return s.restoreReplacement(ctx, activeSessionRequest{TenantID: r.TenantID, UserID: identity.UserID(r.Caller.Request.Subject.ID), CommandID: r.CommandID, OperationID: "identity.mfa.otp-verify", Session: r.Enrollment.Session, CSRFToken: r.Enrollment.CSRFToken}, sealed, ceiling)
}

func nativeOTPReplacementBinding(b identity.CommandBinding) bool {
	return b.SchemaVersion == 1 && (b.OperationID == "identity.mfa.otp-send" && b.SchemaID == "mfa-otp-send" || b.OperationID == "identity.mfa.otp-verify" && b.SchemaID == "mfa-otp-enrollment-confirm")
}

func nativeMFAActionBindingWithObservation(b identity.CommandBinding, observation *session.GetResult) bool {
	return nativeMFAActionBinding(b) || observation != nil && nativeOTPReplacementBinding(b)
}

func (p *passwordActiveTOTPPrimary) permitsCommandBinding(b identity.CommandBinding) bool {
	if p == nil {
		return false
	}
	if p.continuation && (p.request.OperationID == "identity.mfa.otp-send" || p.request.OperationID == "identity.mfa.otp-verify") {
		// OTP's native issuance/consumption schemas are shared with ordinary
		// enable. Only explicit replacement custody may select them here.
		return nativeOTPReplacementBinding(b)
	}
	return nativeMFAActionBinding(b)
}
