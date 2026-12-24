package session

import identity "github.com/faustbrian/go-identity"

// BindMFASecurityKey binds the exact original cookie-only assertion command to
// a password-MFA preparation. It accepts neither OTP/recovery custody nor a
// primary-passkey command. Copies share the original one-time bind claim;
// invalid input does not spend it. No IO, WebAuthn verification, consumption or
// session authority is created. The native executor must authenticate the
// public WebAuthn owner's opaque verified transition and atomically complete
// that exact enrolled factor, original primary/browser/child and session.
// Scalar reconstruction is not a substitute for the protocol owner's custody.
func (s *SessionIssuer) BindMFASecurityKey(p PreparedIssuance, command identity.Command) (PreparedIssuance, error) {
	if s == nil || !s.mfa || !s.mfaPassword && !s.mfaOAuth || p.state == nil || p.state.owner != s || p.state.mfa == nil {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	if p.state.request.state != nil {
		return PreparedIssuance{}, ErrIssuanceAlreadyBound
	}
	metadata, err := p.state.mfa.record.MFAAuthentication().Bindings()
	feature, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, otp := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	_, session := command.SessionToken()
	if err != nil || metadata.Method != "security-key" || !ok || !cookie || otp || recovery || session ||
		feature.Operation != mfaSecurityKeyCompletionOperation() || feature.Binding != p.state.mfa.binding {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	return s.bindMFACommand(p, command)
}

func mfaSecurityKeyCompletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-assert-verify", SchemaID: "mfa-security-key-assert-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}
