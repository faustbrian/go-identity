package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// PasswordResetRequestCaptchaOperation names the closed prepared schema for
// opt-in email reset initiation. The public action, authority and subject
// scope are unchanged. Ordinary reset retains its original schema and bytes.
func PasswordResetRequestCaptchaOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.reset-request",
		SchemaID: "password-reset-request-captcha", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// PasswordResetRequestCaptchaIssuanceID derives the sole distinct CAPTCHA
// issuance identity from the original authenticated journal binding. It must
// not be treated as authorization or as an independently selectable retry key.
func PasswordResetRequestCaptchaIssuanceID(b identity.CommandBinding) (identity.CommandID, error) {
	if b.ValidateFor(PasswordResetRequestCaptchaOperation()) != nil {
		return "", invalidPreparation()
	}
	// Canonical tenant and command IDs exclude the separator. Use an operation-
	// specific domain so this cannot alias the existing signup or other issuance.
	digest := sha256.Sum256([]byte("identity-password-reset-request-captcha-issuance-v1\x00" + string(b.TenantID) + "\x00" + string(b.CommandID)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || id == b.CommandID {
		return "", invalidPreparation()
	}
	return id, nil
}

func resetRequestCaptchaSelected(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation == PasswordResetRequestCaptchaOperation()
}

func validResetRequestCaptchaPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !resetRequestCaptchaSelected(p) || p.Feature.Contributor != (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		p.SubjectType != "user" || p.Lifecycle == nil || p.Lifecycle.EventType != "password.reset.requested.v1" ||
		p.Lifecycle.BeforeVersion != 0 || p.Lifecycle.AfterVersion != 0 ||
		p.Capability != nil || p.OTP != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.SignupCaptchaRequired || (p.CapabilityIssuance == nil) != (p.Delivery == nil) {
		return false
	}
	id, err := PasswordResetRequestCaptchaIssuanceID(b)
	return err == nil && (p.CaptchaEvidence == nil || p.CaptchaEvidence.IssuanceCommandID == string(id))
}

func resetRequestCaptchaField(f identity.FeatureField) bool {
	return f.Name == "captcha" || strings.HasPrefix(f.Name, "captcha.")
}

func originalResetRequestCaptchaCommand(s identity.FeatureCommandSpec) bool {
	if s.Operation != PasswordResetRequestCaptchaOperation() {
		return false
	}
	for _, field := range s.Fields {
		if resetRequestCaptchaField(field) {
			return false
		}
	}
	return true
}

func sameResetRequestCaptchaIntent(original, generated identity.Command) bool {
	a, ok := original.Feature()
	z, restored := generated.Feature()
	if !ok || !restored || !originalResetRequestCaptchaCommand(a) || a.Binding != z.Binding || a.Operation != z.Operation {
		return false
	}
	position := 0
	for _, field := range z.Fields {
		if resetRequestCaptchaField(field) {
			continue
		}
		if position >= len(a.Fields) || a.Fields[position].Name != field.Name {
			return false
		}
		old, e := encodeFeatureValue(a.Fields[position].Value)
		value, err := encodeFeatureValue(field.Value)
		if e != nil || err != nil || !bytes.Equal(old, value) {
			return false
		}
		position++
	}
	return position == len(a.Fields)
}
