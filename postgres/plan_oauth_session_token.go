package postgres

import (
	"bytes"
	"crypto/sha256"
	"math"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// The authenticated-session exchange consumes its original anti-replay proof
// in the issuer command (oauth-server-oidc SI-10). Its only base is the ordinary
// protected feature declaration; it cannot issue another capability or borrow
// another profile's generation, delivery, or authentication phases.
func validOAuthSessionTokenPlan(b identity.CommandBinding, p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation == oauthSessionTokenOperation() && validOAuthSessionTokenBinding(b) && validProtectedSingleProofPlan(b, p)
}

func validSessionTransferConsumePlan(b identity.CommandBinding, p CommandPlan) bool {
	r := SessionTransferConsumeRegistration()
	return p.Feature != nil && *p.Feature == r && validSessionTransferConsumeBinding(b) &&
		p.SubjectType == "session" && p.Lifecycle != nil && *p.Lifecycle == (LifecyclePlan{EventType: "session.transfer.consumed.v1", AfterVersion: 1}) &&
		validProtectedSingleProofPlan(b, p)
}

func validProtectedSingleProofPlan(b identity.CommandBinding, p CommandPlan) bool {
	owner := ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}
	if p.SubjectType == "" {
		return false
	}
	if p.Capability == nil || validateCapabilityPlan(b, p.Capability) != nil || p.CommandCounters == nil || len(p.Contributors) != 6 || p.Contributors[5] != owner {
		return false
	}
	if p.RiskEvidence != nil || p.OTP != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation || p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil || p.MFACompletion != nil || p.MFAContinuation != nil || p.CapabilityIssuance != nil || p.Delivery != nil || p.OrganizationInvitationOrigin != nil || p.SCIMUserUpdate != nil || p.SCIMBulkDenial != 0 || p.APIKeyVerification != nil {
		return false
	}
	return true
}

// Fixed profiles wrap an exact nonrecursive native declaration.
// Select the discriminant from the closed binding, never from untrusted wire.
func protectedSingleProofProfile(b identity.CommandBinding) (string, bool) {
	if requiredPasswordChangeBinding(b) {
		return "identity-password-required-change-proof-v1", true
	}
	if validSSODomainEvidenceBinding(b) {
		return "identity-sso-domain-evidence-proof-v1", true
	}
	if validSessionBearerBinding(b, SessionBearerIssueRegistration()) {
		return sessionBearerIssueProofProfile, true
	}
	if validOAuthSessionTokenBinding(b) {
		return "identity-oauth-session-token-proof-v1", true
	}
	if validSessionTransferConsumeBinding(b) {
		return "identity-session-transfer-proof-v1", true
	}
	if validPrivacyDownloadConsumptionBinding(b) {
		return privacyDownloadConsumptionProofProfile, true
	}
	return "", false
}

func encodeProtectedSingleProofPlan(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	profile, ok := protectedSingleProofProfile(b)
	if !ok || !validOAuthSessionTokenPlan(b, p) && !validSessionTransferConsumePlan(b, p) && !validPrivacyDownloadConsumptionPlan(b, p) && !validSessionBearerIssuePlan(b, p) && !validSSODomainEvidencePlan(b, p) && !validRequiredPasswordChangePlan(b, p) {
		return nil, invalidPlan()
	}
	ownerIndex := 5
	if profile == sessionBearerIssueProofProfile {
		ownerIndex = 4
	}
	if profile == privacyDownloadConsumptionProofProfile {
		ownerIndex = 3
	}
	owner := p.Contributors[ownerIndex]
	base := p
	base.Capability, base.Contributors = nil, p.Contributors[:ownerIndex]
	wire, err := encodeFeaturePlanMode(b, fp, base, true)
	if err != nil {
		return nil, err
	}
	encoded := cborMap(map[string][]byte{
		"base": cborBytes(wire), "profile": cborText(profile), "version": cborUint(1),
		"capability":  encodeCapabilityPlan(p.Capability),
		"contributor": cborMap(map[string][]byte{"owner": cborText(owner.Owner), "contract_id": cborText(owner.ContractID), "version": cborUint(uint64(owner.Version))}),
	})
	if len(encoded) > 65536 {
		return nil, invalidPlan()
	}
	return encoded, nil
}

func decodeProtectedSingleProofPlan(b identity.CommandBinding, fp [32]byte, data []byte) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.UnavailableError{} }
	profile, selected := protectedSingleProofProfile(b)
	if !selected || len(data) == 0 || len(data) > 65536 {
		return fail()
	}
	r := planReader{attributeReader: attributeReader{data: data}, ok: true}
	r.expect(5, 5)
	r.key("base")
	n, ok := r.head(2)
	// Each exact flat base rejects nested proof or generation envelopes.
	baseMap := byte(0xa9)
	if profile == privacyDownloadConsumptionProofProfile {
		baseMap = 0xa8
	}
	if !r.ok || !ok || n == 0 || n > uint64(len(r.data)) || r.data[0] != baseMap {
		return fail()
	}
	base, err := decodeFeaturePlanMode(b, fp, r.data[:int(n)], true)
	if err != nil {
		return fail()
	}
	r.data = r.data[int(n):]
	r.key("profile")
	r.consume(cborText(profile))
	r.key("version")
	r.consume(cborUint(1))
	r.key("capability")
	r.expect(5, 7)
	p := &CapabilityPlan{Purpose: capability.Purpose(b.OperationID)}
	if profile == "identity-sso-domain-evidence-proof-v1" {
		p.Purpose = "identity.sso.domain-verify"
	}
	r.key("purpose")
	r.consume(cborText(string(p.Purpose)))
	r.key("max_uses")
	p.MaxUses = uint32(r.number(math.MaxUint32))
	r.key("expires_at")
	p.ExpiresAt = time.Unix(int64(r.number(253402300799)), 0).UTC()
	r.key("capability_id")
	p.CapabilityID = r.string(256)
	r.key("replay_digest")
	r.digest(&p.ReplayDigest)
	r.key("proof_fingerprint")
	r.digest(&p.ProofFingerprint)
	r.key("replay_key_version")
	p.ReplayKeyVersion = uint32(r.number(math.MaxUint32))
	r.key("contributor")
	owner := readFeaturePlanContributor(&r)
	if !r.ok || len(r.data) != 0 {
		return fail()
	}
	base.Capability, base.Contributors = p, append(base.Contributors, owner)
	canonical, err := encodeProtectedSingleProofPlan(b, fp, base)
	if err != nil || !bytes.Equal(canonical, data) {
		return fail()
	}
	base.Digest = sha256.Sum256(data)
	return base, nil
}
