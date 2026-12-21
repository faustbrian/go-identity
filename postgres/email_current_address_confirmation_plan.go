package postgres

import (
	"bytes"
	"crypto/sha256"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const currentAddressConfirmationProofProfile = "identity-email-current-address-confirmation-proof-v1"

// The closed protected base is kernel, audit, outbox, native email and counters.
const currentAddressConfirmationProofIndex = 5

func currentAddressChangeConfirmationClaimed(b identity.CommandBinding, p CommandPlan) bool {
	return b.SchemaID == currentAddressChangeConfirmationSchema || p.Feature != nil && p.Feature.Operation.SchemaID == currentAddressChangeConfirmationSchema
}

func validCurrentAddressChangeConfirmationPlan(b identity.CommandBinding, p CommandPlan, preparation bool) bool {
	op := CurrentAddressChangeConfirmationOperation()
	if b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.UserID == "" ||
		p.Feature == nil || p.Feature.Operation != op || p.Feature.Contributor != (ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) || p.SubjectType != "identifier" ||
		!managedEmailRequestLifecycle(op, p.Lifecycle) || p.CommandCounters == nil || p.CommandCounters.PolicyVersion == 0 || p.CommandCounters.Fingerprint == ([32]byte{}) ||
		p.Capability == nil || validateCapabilityPlan(b, p.Capability) != nil || p.Capability.ExpiresAt.Location() != time.UTC || p.Capability.ExpiresAt.Nanosecond() != 0 || p.OTP != nil || p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil || p.MFACompletion != nil || p.MFAContinuation != nil ||
		p.OrganizationInvitationOrigin != nil || p.SCIMUserUpdate != nil || p.SCIMBulkDenial != 0 || p.APIKeyVerification != nil || p.IdentifierAdmission != nil || p.AccountLinkState != nil ||
		len(p.Audits) != 1 || p.Audits[0].EventType != "identity.identifier.request_verification" || p.Audits[0].RetentionClass != "protected" {
		return false
	}
	// Existing protected command participants retain their original order.
	if preparation && len(p.Contributors) != 6 || !preparation && len(p.Contributors) != 8 {
		return false
	}
	proofIndex := len(p.Contributors) - 1
	if !preparation {
		proofIndex -= 2
		if !validManagedEmailIssuance(b, p) || p.CapabilityIssuance.RequiredPasswordChangeUserID != "" ||
			p.Contributors[len(p.Contributors)-2] != p.CapabilityIssuance.Contributor || p.Contributors[len(p.Contributors)-1] != p.Delivery.Contributor {
			return false
		}
	} else if p.CapabilityIssuance != nil || p.Delivery != nil {
		return false
	}
	return proofIndex == currentAddressConfirmationProofIndex && p.Contributors[proofIndex] == (ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1})
}

func currentAddressChangeConfirmationPreparationFinal(b identity.CommandBinding, original, final CommandPlan) bool {
	if !validCurrentAddressChangeConfirmationPlan(b, original, true) || !validCurrentAddressChangeConfirmationPlan(b, final, false) {
		return false
	}
	withoutOutputs := final
	withoutOutputs.CapabilityIssuance, withoutOutputs.Delivery = nil, nil
	withoutOutputs.Contributors = final.Contributors[:len(final.Contributors)-2]
	// Compare the entire original declaration, including immutable proof/replay
	// identity, instead of selectively copying fields that could drift later.
	a, ea := encodeCurrentAddressChangeConfirmationPlan(b, [32]byte{1}, original)
	z, ez := encodeCurrentAddressChangeConfirmationPlan(b, [32]byte{1}, withoutOutputs)
	return ea == nil && ez == nil && bytes.Equal(a, z)
}

func encodeCurrentAddressChangeConfirmationFlat(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	if p.Capability != nil || p.CapabilityIssuance != nil || p.Delivery != nil {
		return nil, invalidPlan()
	}
	return encodeFeaturePlanMode(b, fp, p, true)
}

func encodeCurrentAddressChangeConfirmationIssuance(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	return encodeIssuanceWrappedPlan(b, fp, p, encodeCurrentAddressChangeConfirmationFlat)
}

func encodeCurrentAddressChangeConfirmationBase(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	if p.Delivery != nil {
		return encodeDeliveryWrappedPlan(b, fp, p, encodeCurrentAddressChangeConfirmationIssuance)
	}
	return encodeCurrentAddressChangeConfirmationFlat(b, fp, p)
}

func encodeCurrentAddressChangeConfirmationPlan(b identity.CommandBinding, fp [32]byte, p CommandPlan) ([]byte, error) {
	preparation := p.CapabilityIssuance == nil && p.Delivery == nil
	if !validCurrentAddressChangeConfirmationPlan(b, p, preparation) {
		return nil, invalidPlan()
	}
	base := p
	base.Capability = nil
	base.Contributors = append([]ContributorDescriptor(nil), p.Contributors[:currentAddressConfirmationProofIndex]...)
	if !preparation {
		base.Contributors = append(base.Contributors, p.Contributors[currentAddressConfirmationProofIndex+1:]...)
	}
	wire, err := encodeCurrentAddressChangeConfirmationBase(b, fp, base)
	if err != nil {
		return nil, err
	}
	owner := p.Contributors[currentAddressConfirmationProofIndex]
	result := cborMap(map[string][]byte{
		"base": cborBytes(wire), "profile": cborText(currentAddressConfirmationProofProfile), "version": cborUint(1),
		"capability":  encodeCapabilityPlan(p.Capability),
		"contributor": cborMap(map[string][]byte{"owner": cborText(owner.Owner), "contract_id": cborText(owner.ContractID), "version": cborUint(uint64(owner.Version))}),
	})
	if len(result) > 65536 {
		return nil, invalidPlan()
	}
	return result, nil
}

func decodeCurrentAddressChangeConfirmationFlat(b identity.CommandBinding, fp [32]byte, wire []byte) (CommandPlan, error) {
	// Only the counter-backed flat declaration is legal. No proof, delivery or
	// issuance envelope can recurse through this leaf of the closed grammar.
	if len(wire) == 0 || wire[0] != 0xa9 {
		return CommandPlan{}, identity.UnavailableError{}
	}
	return decodeFeaturePlanMode(b, fp, wire, true)
}

func decodeCurrentAddressChangeConfirmationIssuance(b identity.CommandBinding, fp [32]byte, wire []byte) (CommandPlan, error) {
	if len(wire) == 0 || wire[0] != 0xa4 {
		return CommandPlan{}, identity.UnavailableError{}
	}
	return decodeIssuanceWrappedPlan(b, fp, wire, decodeCurrentAddressChangeConfirmationFlat, encodeCurrentAddressChangeConfirmationIssuance)
}

func decodeCurrentAddressChangeConfirmationBase(b identity.CommandBinding, fp [32]byte, wire []byte) (CommandPlan, error) {
	if len(wire) > 0 && wire[0] == 0xa3 {
		return decodeDeliveryWrappedPlan(b, fp, wire, decodeCurrentAddressChangeConfirmationIssuance, encodeCurrentAddressChangeConfirmationBase)
	}
	return decodeCurrentAddressChangeConfirmationFlat(b, fp, wire)
}

func decodeCurrentAddressChangeConfirmationPlan(b identity.CommandBinding, fp [32]byte, wire []byte) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.UnavailableError{} }
	if len(wire) == 0 || len(wire) > 65536 {
		return fail()
	}
	r := planReader{attributeReader: attributeReader{data: wire}, ok: true}
	r.expect(5, 5)
	r.key("base")
	n, ok := r.head(2)
	if !r.ok || !ok || n == 0 || n > uint64(len(r.data)) {
		return fail()
	}
	base, err := decodeCurrentAddressChangeConfirmationBase(b, fp, r.data[:int(n)])
	if err != nil {
		return fail()
	}
	r.data = r.data[int(n):]
	r.key("profile")
	r.consume(cborText(currentAddressConfirmationProofProfile))
	r.key("version")
	r.consume(cborUint(1))
	r.key("capability")
	r.expect(5, 7)
	p := &CapabilityPlan{Purpose: "identity.email.change-request"}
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
	if !r.ok || len(r.data) != 0 || len(base.Contributors) < currentAddressConfirmationProofIndex {
		return fail()
	}
	base.Capability = p
	base.Contributors = append(append(append([]ContributorDescriptor(nil), base.Contributors[:currentAddressConfirmationProofIndex]...), owner), base.Contributors[currentAddressConfirmationProofIndex:]...)
	canonical, err := encodeCurrentAddressChangeConfirmationPlan(b, fp, base)
	if err != nil || !bytes.Equal(canonical, wire) {
		return fail()
	}
	base.Digest = sha256.Sum256(wire)
	return base, nil
}
