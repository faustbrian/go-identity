package postgres

import (
	"bytes"
	"crypto/sha256"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// APIKeyVerificationPlan declares an original authentication attempt, not a key
// mutation. KeyVersion is the original known key version whose optional Narrow
// transition may advance exactly once; zero is required for an unknown key.
// The exact native owner must compare the secret and recheck current authority
// inside Work. This value conveys neither authentication nor permission to
// narrow. Ordinary verification never advances a key/root/configuration epoch.
type APIKeyVerificationPlan struct {
	KeyVersion uint64
}

const apiKeyVerificationProfile = "identity-apikey-verification-v1"

// Map arity is shared with the existing delivery envelope. Inspect only the
// bounded canonical profile prefix to choose an owner; the selected decoder
// still validates every field and the complete canonical representation.
func apiKeyVerificationEnvelope(wire []byte) bool {
	if len(wire) == 0 || len(wire) > 65536 {
		return false
	}
	r := planReader{attributeReader: attributeReader{data: wire}, ok: true}
	r.expect(5, 3)
	r.key("base")
	n, ok := r.head(2)
	if !r.ok || !ok || n == 0 || n > 65000 || n > uint64(len(r.data)) {
		return false
	}
	r.data = r.data[int(n):]
	r.key("profile")
	r.consume(cborText(apiKeyVerificationProfile))
	return r.ok
}

func apiKeyVerificationOperation(anonymous bool) identity.FeatureOperation {
	op := identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.verify", SchemaID: "apikey-verify-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}
	if anonymous {
		op.SchemaID = "apikey-verify-unknown-v1"
		op.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
	}
	return op
}

func organizationAPIKeyVerificationOperation() identity.FeatureOperation {
	op := apiKeyVerificationOperation(true)
	op.SchemaID = "apikey-verify-organization-v1"
	return op
}

func isAPIKeyVerificationOperation(op identity.FeatureOperation) bool {
	return op == apiKeyVerificationOperation(false) || op == apiKeyVerificationOperation(true) || op == organizationAPIKeyVerificationOperation()
}

func validAPIKeyVerificationBinding(b identity.CommandBinding, op identity.FeatureOperation) bool {
	if !isAPIKeyVerificationOperation(op) || b.ValidateFor(op) != nil {
		return false
	}
	if op == apiKeyVerificationOperation(false) {
		return b.ActorKind == authorization.SubjectAPIKey
	}
	if b.AnonymousFlowID != string(b.CommandID) {
		return false
	}
	if op == organizationAPIKeyVerificationOperation() {
		// SI-07/SI-08: the attempt is scoped without a human subject; the
		// actual key remains the actor, independently of its creator's membership.
		return b.ActorKind == authorization.SubjectAPIKey
	}
	return b.ActorKind == authorization.SubjectServiceAccount
}

func apiKeyVerificationDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey", Version: 1}
}

// apiKeyVerificationReductionAudit closes the verify-time reduction to exactly
// two lifecycle/audit pairs: Narrow changes permissions with an update audit,
// Revoke revokes the key with a delete audit. The owner selects the pair from
// its configured disposition when it builds the plan; nothing else is valid.
func apiKeyVerificationReductionAudit(event string) (string, bool) {
	switch event {
	case "api_key.permissions_changed.v1":
		return "identity.api_key.update", true
	case "api_key.revoked.v1":
		return "identity.api_key.delete", true
	}
	return "", false
}

func validAPIKeyVerificationPlan(b identity.CommandBinding, p CommandPlan) bool {
	if p.APIKeyVerification == nil || p.Feature == nil || p.Feature.Contributor != apiKeyVerificationDescriptor() || !validAPIKeyVerificationBinding(b, p.Feature.Operation) || p.Lifecycle == nil {
		return false
	}
	reductionAudit, ok := apiKeyVerificationReductionAudit(p.Lifecycle.EventType)
	if !ok || *p.Lifecycle != (LifecyclePlan{EventType: p.Lifecycle.EventType}) {
		return false
	}
	// This first native profile is unlimited and has no projected authority or
	// side-channel effects. Other workflows retain their own atomic participants.
	if p.Capability != nil || p.CapabilityIssuance != nil || p.Delivery != nil || p.OTP != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation || p.IdentifierAdmission != nil || p.SignupAcceptance || p.MagicLinkRequestAcceptance || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil || p.MFACompletion != nil || p.MFAContinuation != nil || p.OrganizationInvitationOrigin != nil {
		return false
	}
	n := 2
	if p.Feature.Operation == apiKeyVerificationOperation(true) {
		n = 1
		if b.ActorKind != authorization.SubjectServiceAccount || b.AnonymousFlowID != string(b.CommandID) || p.SubjectType != "authentication_attempt" || p.APIKeyVerification.KeyVersion != 0 {
			return false
		}
	} else if b.ActorKind != authorization.SubjectAPIKey || p.SubjectType != "api_key" || p.APIKeyVerification.KeyVersion == 0 || p.APIKeyVerification.KeyVersion == math.MaxUint64 {
		return false
	}
	if len(p.Audits) != n || p.Audits[0].EventType != "identity.api_key.authenticate" || p.Audits[0].EventIndex != 0 {
		return false
	}
	for i, a := range p.Audits {
		if a.RetentionClass != "protected" || !a.Required || i == 1 && (a.EventType != reductionAudit || a.EventIndex != 1) {
			return false
		}
	}
	return true
}

func encodeAPIKeyVerificationPlan(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	if !validAPIKeyVerificationPlan(b, p) {
		return nil, invalidPlan()
	}
	version := p.APIKeyVerification.KeyVersion
	p.APIKeyVerification = nil
	base, err := encodeFeaturePlanMode(b, fp, p, true)
	if err != nil || len(base) > 65000 {
		return nil, invalidPlan()
	}
	return cborMap(map[string][]byte{"base": cborBytes(base), "profile": cborText(apiKeyVerificationProfile), "key_version": cborUint(version)}), nil
}

func decodeAPIKeyVerificationPlan(b identity.CommandBinding, fp [32]byte, wire []byte) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.UnavailableError{} }
	if len(wire) == 0 || len(wire) > 65536 {
		return fail()
	}
	r := planReader{attributeReader: attributeReader{data: wire}, ok: true}
	r.expect(5, 3)
	r.key("base")
	n, ok := r.head(2)
	if !r.ok || !ok || n == 0 || n > 65000 || n > uint64(len(r.data)) || r.data[0] != 0xa8 {
		return fail()
	}
	// The only base is a plain v2 feature declaration. Never recurse through
	// another wrapper selected by untrusted retained bytes.
	base := r.data[:int(n)]
	r.data = r.data[int(n):]
	r.key("profile")
	r.consume(cborText(apiKeyVerificationProfile))
	r.key("key_version")
	version := r.number(math.MaxUint64)
	if !r.ok || len(r.data) != 0 {
		return fail()
	}
	p, err := decodeFeaturePlanMode(b, fp, base, true)
	if err != nil {
		return fail()
	}
	p.APIKeyVerification = &APIKeyVerificationPlan{KeyVersion: version}
	canonical, err := encodeAPIKeyVerificationPlan(b, fp, p)
	if err != nil || !bytes.Equal(canonical, wire) {
		return fail()
	}
	p.Digest = sha256.Sum256(wire)
	return p, nil
}

func cloneAPIKeyVerificationPlan(p *APIKeyVerificationPlan) *APIKeyVerificationPlan {
	if p == nil {
		return nil
	}
	copy := *p
	return &copy
}
