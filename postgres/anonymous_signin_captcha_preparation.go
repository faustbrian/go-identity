package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// AnonymousSigninCaptchaIssuanceID derives the sole distinct CAPTCHA issuance
// identity for the original native anonymous-signin command. The exact native
// owner must separately require the selected proof and authenticate its original
// flow and configuration. This identity grants no authority or independent retry.
func AnonymousSigninCaptchaIssuanceID(b identity.CommandBinding) (identity.CommandID, error) {
	if b.ValidateFor(anonymousCreationOperation()) != nil {
		return "", invalidPreparation()
	}
	// Canonical tenant and command IDs exclude the separator. Keep this action's
	// issuance distinct from password and magic-link proofs for the same command.
	digest := sha256.Sum256([]byte("identity-anonymous-signin-captcha-issuance-v1\x00" + string(b.TenantID) + "\x00" + string(b.CommandID)))
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || id == b.CommandID {
		return "", invalidPreparation()
	}
	return id, nil
}

func anonymousSigninCaptchaSelected(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation == anonymousCreationOperation() && p.CaptchaEvidence != nil
}

func validAnonymousSigninCaptchaPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !anonymousSigninCaptchaSelected(p) || p.Feature.Contributor != anonymousCreationDescriptor() ||
		p.SubjectType != "anonymous_flow" || p.Lifecycle == nil || *p.Lifecycle != (LifecyclePlan{EventType: "anonymous.created.v1"}) ||
		p.Capability != nil || p.CapabilityIssuance != nil || p.Delivery != nil || p.OTP != nil || p.RiskEvidence != nil ||
		p.CommandCounters != nil || p.CaptchaReplayReservation || p.SignupAcceptance || p.SignupCaptchaRequired ||
		p.MagicLinkRequestAcceptance || p.MagicLinkRegistration != nil || p.PhoneSignupRequestAcceptance {
		return false
	}
	id, err := AnonymousSigninCaptchaIssuanceID(b)
	return err == nil && p.CaptchaEvidence.IssuanceCommandID == string(id) && validateCaptchaEvidencePlan(b, p) == nil
}

func anonymousSigninGeneratedField(f identity.FeatureField) bool {
	return f.Name == "captcha" || strings.HasPrefix(f.Name, "captcha.") || strings.HasPrefix(f.Name, "session.result.")
}

// Compare only after native final admission has parsed the complete session
// projection and the exact risk owner has authenticated the closed CAPTCHA
// attachment. Namespace filtering must not replace either owner's parser.
func sameAnonymousSigninCaptchaIntent(original, generated identity.Command) bool {
	a, ok := original.Feature()
	z, restored := generated.Feature()
	if !ok || !restored || a.Operation != anonymousCreationOperation() || a.Binding != z.Binding || a.Operation != z.Operation {
		return false
	}
	for _, field := range a.Fields {
		if anonymousSigninGeneratedField(field) {
			return false
		}
	}
	position := 0
	for _, field := range z.Fields {
		if anonymousSigninGeneratedField(field) {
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
