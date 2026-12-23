package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// MagicLinkRequestCaptchaOperation selects original CAPTCHA preparation for
// opt-in magic-link initiation. It preserves the public action and anonymous
// subject scope; ordinary requests retain their original schema and bytes.
func MagicLinkRequestCaptchaOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/magiclink", OperationID: "identity.magic-link.request",
		SchemaID: "magic-link-request-captcha", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// MagicLinkRequestCaptchaIssuanceID derives a CAPTCHA issuance identity from
// the original authenticated journal binding. It is not authority or an
// independently selectable retry identity. The selected request profile no
// longer requires it: each admission attempt uses a fresh issuance identity.
func MagicLinkRequestCaptchaIssuanceID(b identity.CommandBinding) (identity.CommandID, error) {
	if b.ValidateFor(MagicLinkRequestCaptchaOperation()) != nil {
		return "", invalidPreparation()
	}
	// Canonical tenant and command IDs exclude the separator. This operation's
	// domain cannot alias reset/signup CAPTCHA issuance for the same command.
	digest := sha256.Sum256([]byte("identity-magic-link-request-captcha-issuance-v1\x00" + string(b.TenantID) + "\x00" + string(b.CommandID)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || id == b.CommandID {
		return "", invalidPreparation()
	}
	return id, nil
}

func magicLinkRequestCaptchaSelected(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation == MagicLinkRequestCaptchaOperation()
}

func validMagicLinkRequestCaptchaPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !magicLinkRequestCaptchaSelected(p) || p.Feature.Contributor != (ContributorDescriptor{Owner: "identity/magiclink/postgres", ContractID: "identity.magiclink", Version: 1}) ||
		p.SubjectType != "user" || p.Lifecycle == nil || p.Lifecycle.EventType != "magic-link.requested.v1" ||
		p.Lifecycle.BeforeVersion != 0 || p.Lifecycle.AfterVersion != 0 ||
		p.Capability != nil || p.OTP != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRegistration != nil || p.PhoneSignupRequestAcceptance ||
		(p.CapabilityIssuance == nil) != (p.Delivery == nil) {
		return false
	}
	// Each admission attempt verifies under its own issuance identity, so a
	// rejected token never burns the request's idempotency key.
	return p.CaptchaEvidence == nil || validateCaptchaEvidencePlan(b, p) == nil
}

func magicLinkRequestCaptchaField(f identity.FeatureField) bool {
	return f.Name == "captcha" || strings.HasPrefix(f.Name, "captcha.")
}

func originalMagicLinkRequestCaptchaCommand(s identity.FeatureCommandSpec) bool {
	if s.Operation != MagicLinkRequestCaptchaOperation() {
		return false
	}
	for _, field := range s.Fields {
		if magicLinkRequestCaptchaField(field) {
			return false
		}
	}
	return true
}

func sameMagicLinkRequestCaptchaIntent(original, generated identity.Command) bool {
	a, ok := original.Feature()
	z, restored := generated.Feature()
	if !ok || !restored || !originalMagicLinkRequestCaptchaCommand(a) || a.Binding != z.Binding || a.Operation != z.Operation {
		return false
	}
	position := 0
	for _, field := range z.Fields {
		if magicLinkRequestCaptchaField(field) {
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
