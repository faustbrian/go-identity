package postgres

import (
	"crypto/sha256"
	"math"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// MFAOTPReplacementSessionSource identifies the complete original record using
// this owner's canonical codec and existing native effect digest. It performs
// no IO or authentication, retains no mutable record and grants no custody,
// active-session admission or permission to revoke. Invalid records return
// ErrInvalidRecord and a zero source. The returned tuple is safe to copy.
func MFAOTPReplacementSessionSource(original session.Session) (kernel.OTPReplacementSessionSource, error) {
	spec, err := original.Bindings()
	if err != nil {
		return kernel.OTPReplacementSessionSource{}, ErrInvalidRecord
	}
	wire, _, err := encodeRecord(original)
	if err != nil {
		return kernel.OTPReplacementSessionSource{}, err
	}
	defer clear(wire)
	return kernel.OTPReplacementSessionSource{SessionID: spec.SessionID, SessionVersion: spec.Version, RecordDigest: sha256.Sum256(wire)}, nil
}

// NewMFAOTPReplacementSessionEffect separately selects atomic whole-subject
// session revocation for native email-OTP successor confirmation. Ordinary OTP
// enable, sends, login and step-up remain unselected. The actual native MFA
// activation callback must establish original replacement/proof/recipient
// custody in the same Work; command fields alone grant no authority. Install
// MFAOTPReplacementSessionMigrationSource after the retained disposition prefix.
// All existing rollback, recovery and 1024-session bounds remain unchanged.
func NewMFAOTPReplacementSessionEffect(c Config, p IdentifierAdmissionConfig) (*MFARecoverySessionEffect, error) {
	effect, err := NewMFARecoverySessionEffect(c, p)
	if err != nil {
		return nil, err
	}
	effect.otpReplacement = true
	return effect, nil
}

func mfaOTPReplacementSessionScope(b identity.CommandBinding, f kernel.FeatureRegistration, l kernel.LifecyclePlan) bool {
	_, err := identity.ParseCommandID(b.RecordID)
	return err == nil && b.RecordID != string(b.UserID) && b.SchemaVersion == 1 && b.OperationID == "identity.mfa.otp-verify" && b.SchemaID == "mfa-otp-enrollment-confirm" && f.Operation == (identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}) && f.Contributor == (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) && l.EventType == "factor.enrolled.v1" && l.BeforeVersion > 0 && l.BeforeVersion < math.MaxUint64 && l.AfterVersion == l.BeforeVersion+1
}

func requireOTPReplacementCommand(spec identity.FeatureCommandSpec) error {
	var parent, purpose, channel string
	for _, field := range spec.Fields {
		var selected *string
		switch field.Name {
		case "factor.parent-command":
			selected = &parent
		case "factor.parent-purpose":
			selected = &purpose
		case "factor.otp.channel":
			selected = &channel
		default:
			continue
		}
		if field.Value.Kind != identity.FeatureText || *selected != "" {
			return identity.ForbiddenError{}
		}
		*selected = field.Value.Text
	}
	parentID, err := identity.ParseCommandID(parent)
	if err != nil || parentID == spec.Binding.CommandID || parent == spec.Binding.RecordID || purpose != "identity.mfa.factor-update" || channel != "email" {
		return identity.ForbiddenError{}
	}
	return nil
}

func (e *MFARecoverySessionEffect) primaryAdmission(original session.Session, b identity.CommandBinding) (revokeRecordAuthority, error) {
	if e == nil {
		return revokeRecordAuthority{}, identity.ForbiddenError{}
	}
	if e.otpReplacement {
		if b.OperationID != "identity.mfa.otp-verify" || !nativeOTPReplacementBinding(b) {
			return revokeRecordAuthority{}, identity.ForbiddenError{}
		}
		// MFA has retired the predecessor before this same-Work disposition.
		// Reuse native original credential/directory/policy mapping without
		// requiring the deliberately retired factor or inventing an observation.
		repository := Repository{revokeAdmission: &SingleFactorSessionAdmissionConfig{Verified: &e.profile}, revokeMFAPassword: &e.profile}
		return repository.revokeRecordAdmission(original, b)
	}
	guard := PasswordMFAActionSessionGuard{config: e.config, profile: e.profile}
	return guard.admission(original, b)
}
