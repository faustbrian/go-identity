package mfapostgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// This only extends the retained primary's current-factor fence during native
// replacement preparation/apply. Ordinary enrollment, caller-built contributors
// and post-activation checks cannot select it. Factor-state and recipient SQL
// remain owned by RequireOTPSessionFactor, under the exact callback Work.
func nativeOTPReplacementSessionFactorConsumer(owner kernel.FeatureExecutionContributor, b identity.CommandBinding, f kernel.FeatureRegistration, user identity.UserID, factorID string, expected OTPSessionFactorState) bool {
	p, ok := owner.(*totpURIPhase)
	if !ok || p == nil || p.activated || p.primary == nil || p.pending == nil || p.pending.Replacement == nil || p.pending.Replacement.OTPReplacement == nil || p.otpReplacementConfiguration() == nil {
		return false
	}
	if b.SchemaVersion != 1 || b.UserID != user || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(user) || f.Contributor != p.Descriptor() || f.Operation != p.operation() {
		return false
	}
	sending := p.send != nil && p.otpConfirmation == nil && b.OperationID == otpSendOperation().OperationID && b.SchemaID == otpSendOperation().SchemaID
	confirming := p.otpConfirmation != nil && p.send == nil && b.OperationID == otpConfirmationOperation().OperationID && b.SchemaID == otpConfirmationOperation().SchemaID
	if !sending && !confirming {
		return false
	}
	in := p.pending.Replacement
	if string(in.Before.ID) != factorID || in.Record.Original.CredentialID != factorID || in.Record.Original.CredentialVersion != expected.EnrollmentVersion || in.Record.FactorAuthorityVersion != expected.AuthorityVersion {
		return false
	}
	original, err := p.primary.Original()
	if err != nil {
		return false
	}
	bound, err := original.Bindings()
	if err != nil || bound.TenantID != b.TenantID || bound.UserID != user || bound.SessionID != in.Record.Original.Proof.SessionID || bound.Version != in.Record.Original.Proof.SessionVersion {
		return false
	}
	factor, err := original.MFAAuthentication().Bindings()
	return err == nil && factor.Method == "otp" && factor.FactorID == factorID && factor.EnrollmentVersion == expected.EnrollmentVersion && factor.FactorAuthorityVersion == expected.AuthorityVersion
}
