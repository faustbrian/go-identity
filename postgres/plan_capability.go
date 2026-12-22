package postgres

import (
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// CapabilityPlan freezes one signed, single-use capability's participant input.
// Purpose must match the command operation exactly. CapabilityID, ExpiresAt and
// MaxUses are the signed consumption identity; MaxUses must be one. ExpiresAt
// is a positive whole-second UTC instant within PostgreSQL years 1..9999.
// ReplayDigest is the participant's independently keyed, domain-separated replay
// lookup, not Reference.Digest or raw bearer bytes; ReplayKeyVersion selects its
// retained key. ProofFingerprint binds the validated immutable proof envelope.
// Digests and key version must be nonzero. The enclosing command fingerprint
// separately binds target identities and expected authority versions.
//
// This is declaration metadata, never cryptographic validation, freshness or
// transaction authority. The current Coordinator can reserve identifier intent
// through the typed contributor, but cannot Begin domain execution until the
// remaining participant phases exist. Do not mutate caller-owned
// inputs concurrently with digest preparation. Diagnostics are redacted and
// serialization is rejected; historical plans use the private canonical codec.
type CapabilityPlan struct {
	CapabilityID     string
	Purpose          capability.Purpose
	ReplayDigest     [32]byte
	ReplayKeyVersion uint32
	ProofFingerprint [32]byte
	ExpiresAt        time.Time
	MaxUses          uint32
}

// Format hides retained proof and replay metadata for every formatting verb.
func (CapabilityPlan) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CapabilityPlan(redacted)"))
}

// MarshalJSON prevents accidental export of retained proof metadata.
func (CapabilityPlan) MarshalJSON() ([]byte, error) { return nil, invalidPlan() }

func validateCapabilityPlan(binding identity.CommandBinding, plan *CapabilityPlan) error {
	if plan == nil {
		return nil
	}
	if binding.OperationID == ssoDomainEvidenceOperation().OperationID {
		if !validSSODomainEvidenceBinding(binding) || plan.Purpose != "identity.sso.domain-verify" || !validCapabilityConsumptionInput(*plan) || plan.ExpiresAt.Location() != time.UTC || plan.ExpiresAt.Nanosecond() != 0 {
			return invalidPlan()
		}
		return nil
	}
	if op := identity.OAuthReauthenticationOperation(); binding.OperationID == op.OperationID {
		if !validProviderConsumptionBinding(binding, op) || plan.Purpose != OAuthReauthenticationCallbackPurpose || !validCapabilityConsumptionInput(*plan) ||
			plan.ExpiresAt.Location() != time.UTC || plan.ExpiresAt.Nanosecond() != 0 {
			return invalidPlan()
		}
		return nil
	}
	if binding.OperationID == oneTapCallbackPurpose && binding.SchemaID == OneTapLinkCallbackOperation().SchemaID {
		// The signed-in link consumes only its own purpose, never a sign-in grant.
		if !validOneTapLinkCallbackBinding(binding) || plan.Purpose != oneTapLinkCallbackPurpose || !validCapabilityConsumptionInput(*plan) ||
			plan.ExpiresAt.Location() != time.UTC || plan.ExpiresAt.Nanosecond() != 0 {
			return invalidPlan()
		}
		return nil
	}
	mfa := mfaCompletionPurpose(binding.OperationID) && plan.Purpose == "identity.mfa.complete"
	if !mfa && plan.Purpose != capability.Purpose(binding.OperationID) || !validCapabilityConsumptionInput(*plan) {
		return invalidPlan()
	}
	switch binding.OperationID {
	case "identity.email.change-request":
		if binding.ValidateFor(CurrentAddressChangeConfirmationOperation()) != nil {
			return invalidPlan()
		}
	case "identity.password.change":
		if !requiredPasswordChangeBinding(binding) {
			return invalidPlan()
		}
	case identity.DeletionConfirmOperation:
		if (identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeUnknown}).Validate() != nil {
			return invalidPlan()
		}
	case sessionBearerIssueID:
		if !validSessionBearerBinding(binding, SessionBearerIssueRegistration()) {
			return invalidPlan()
		}
	case privacyExportRequestOperation:
		if !validNativePrivacyCapabilityBinding(binding) {
			return invalidPlan()
		}
	case privacyDownloadPurpose:
		if !validPrivacyDownloadConsumptionBinding(binding) {
			return invalidPlan()
		}
	case "identity.session.transfer-consume":
		if !validSessionTransferConsumeBinding(binding) {
			return invalidPlan()
		}
	case "identity.oauth-server.session-token":
		if !validOAuthSessionTokenBinding(binding) {
			return invalidPlan()
		}
	case oauthProxyForwardPurpose:
		if !validOAuthProxyForwardBinding(binding) {
			return invalidPlan()
		}
	case "identity.oauth.callback":
		if !validOAuthCallbackDenialBinding(binding) && binding.ValidateFor(oauthSigninAccountOperation()) != nil {
			return invalidPlan()
		}
	case oneTapCallbackPurpose:
		if !validOneTapCallbackBinding(binding) {
			return invalidPlan()
		}
	case ssoOIDCSigninPurpose:
		if !validSSOOIDCSigninBinding(binding) && !validSSOOIDCExplicitLinkBinding(binding) {
			return invalidPlan()
		}
	case ssoOAuth2SigninPurpose:
		if !validSSOOAuth2SigninBinding(binding) {
			return invalidPlan()
		}
	case ssoSAMLSigninPurpose:
		if !validEnterpriseSigninBinding(binding, SSOSAMLSigninOperation()) {
			return invalidPlan()
		}
	case ssoSAMLIDPConfirmationPurpose:
		if !validSSOSAMLIDPConfirmationBinding(binding) {
			return invalidPlan()
		}
	case ssoSAMLLogoutRelaySettlePurpose:
		if !validSSOSAMLLogoutRelaySettlementBinding(binding) {
			return invalidPlan()
		}
	case ssoBreakGlassConsumeID:
		if !validSSOBreakGlassConsumeBinding(binding) || !validSAMLLogoutRelayInstant(plan.ExpiresAt) {
			return invalidPlan()
		}
	case "identity.identifier.attach", "identity.identifier.verify", "identity.identifier.make-primary", "identity.identifier.replace", "identity.identifier.remove", "identity.account.link-token", "identity.account.unlink", "identity.password.reset-complete", "identity.otp.password-reset", "identity.phone.password-reset-complete", "identity.magic-link.consume", "identity.organization.invitation.accept", "identity.anonymous.upgrade":
	default:
		if !mfa {
			return invalidPlan()
		}
	}
	return nil
}

func validCapabilityConsumptionInput(plan CapabilityPlan) bool {
	if plan.MaxUses != 1 || plan.ReplayKeyVersion == 0 || plan.ProofFingerprint == ([32]byte{}) || !postgresExactTime(plan.ExpiresAt) {
		return false
	}
	_, err := capability.NewReference(plan.CapabilityID, plan.Purpose, plan.ReplayDigest, plan.ExpiresAt)
	return err == nil
}

func validSessionTransferConsumeBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(SessionTransferConsumeRegistration().Operation) == nil && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID)
}

func validOAuthSessionTokenBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(oauthSessionTokenOperation()) == nil && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID)
}

func encodeCapabilityPlan(p *CapabilityPlan) []byte {
	return cborMap(map[string][]byte{
		"capability_id":      cborText(p.CapabilityID),
		"purpose":            cborText(string(p.Purpose)),
		"replay_digest":      cborBytes(p.ReplayDigest[:]),
		"replay_key_version": cborUint(uint64(p.ReplayKeyVersion)),
		"proof_fingerprint":  cborBytes(p.ProofFingerprint[:]),
		"expires_at":         cborUint(uint64(p.ExpiresAt.Unix())),
		"max_uses":           cborUint(uint64(p.MaxUses)),
	})
}
