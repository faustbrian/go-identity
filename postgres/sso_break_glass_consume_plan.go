package postgres

import (
	"bytes"
	"crypto/sha256"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const (
	ssoBreakGlassConsumeBaseProfile = "identity-sso-break-glass-consume-base-v1"
	ssoBreakGlassConsumePlanProfile = "identity-sso-break-glass-consume-v1"
)

var ssoBreakGlassCapabilityConsumer = ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}

func breakGlassConsumeSelected(f *FeatureRegistration) bool {
	return f != nil && f.Operation == SSOBreakGlassConsumeOperation()
}

func breakGlassAuditOnlySelected(f *FeatureRegistration) bool {
	return breakGlassIssueSelected(f) || breakGlassConsumeSelected(f)
}

func cloneSSOBreakGlassConsumption(intent *SSOBreakGlassConsumeIntent) *SSOBreakGlassConsumeIntent {
	if intent == nil {
		return nil
	}
	copy := *intent
	return &copy
}

func validSSOBreakGlassConsumeBase(b identity.CommandBinding, p CommandPlan) bool {
	return validSSOBreakGlassConsumeBinding(b) && breakGlassConsumeSelected(p.Feature) &&
		p.Feature.Contributor == SSOBreakGlassConsumeDescriptor() && p.SSOBreakGlassPolicyVersion != 0 &&
		p.SSOBreakGlassPolicyVersion != ^uint64(0) && p.CapabilityIssuance == nil &&
		p.SSOBreakGlassConsumption == nil && validSSOBreakGlassAuditBase(p, ssoBreakGlassConsumeAudit)
}

func validSSOBreakGlassConsumeCommand(command identity.Command, plan CommandPlan) bool {
	intent, ok := decodeSSOBreakGlassConsume(command)
	if !ok || plan.Capability == nil || plan.Capability.CapabilityID != intent.CapabilityID ||
		plan.SSOBreakGlassConsumption == nil || *plan.SSOBreakGlassConsumption != intent ||
		plan.SSOBreakGlassPolicyVersion != intent.PolicyVersion {
		return false
	}
	f, _ := command.Feature()
	base := plan
	base.Capability, base.SSOBreakGlassConsumption = nil, nil
	return validSSOBreakGlassConsumeBase(f.Binding, base) && validateCapabilityPlan(f.Binding, plan.Capability) == nil
}

func encodeSSOBreakGlassConsumePlan(b identity.CommandBinding, fp [32]byte, plan CommandPlan) ([]byte, error) {
	if plan.Capability == nil || validateCapabilityPlan(b, plan.Capability) != nil || len(plan.Contributors) != 4 ||
		plan.Contributors[3] != ssoBreakGlassCapabilityConsumer || plan.SSOBreakGlassConsumption == nil ||
		plan.SSOBreakGlassConsumption.CapabilityID != plan.Capability.CapabilityID ||
		plan.SSOBreakGlassConsumption.PolicyVersion != plan.SSOBreakGlassPolicyVersion ||
		!validSSOBreakGlassConsumeIntent(b, *plan.SSOBreakGlassConsumption) {
		return nil, invalidPlan()
	}
	intent := plan.SSOBreakGlassConsumption
	base := plan
	base.Capability, base.SSOBreakGlassConsumption = nil, nil
	base.Contributors = plan.Contributors[:3]
	wire, err := encodeFeaturePlanMode(b, fp, base, true)
	if err != nil {
		return nil, err
	}
	encoded := cborMap(map[string][]byte{
		"base": cborBytes(wire), "profile": cborText(ssoBreakGlassConsumePlanProfile), "version": cborUint(1),
		"intent":     cborArray([][]byte{cborText(string(intent.IssuanceCommandID)), cborText(string(intent.PreAuthID)), cborText(string(intent.SessionID))}),
		"capability": encodeCapabilityPlan(plan.Capability),
		"contributor": cborMap(map[string][]byte{"owner": cborText(ssoBreakGlassCapabilityConsumer.Owner),
			"contract_id": cborText(ssoBreakGlassCapabilityConsumer.ContractID), "version": cborUint(1)}),
	})
	if len(encoded) > 65536 {
		return nil, invalidPlan()
	}
	return encoded, nil
}

func decodeSSOBreakGlassConsumePlan(b identity.CommandBinding, fp [32]byte, encoded []byte) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.UnavailableError{} }
	if len(encoded) == 0 || len(encoded) > 65536 || !validSSOBreakGlassConsumeBinding(b) {
		return fail()
	}
	r := planReader{attributeReader: attributeReader{data: encoded}, ok: true}
	r.expect(5, 6)
	r.key("base")
	n, ok := r.head(2)
	if !r.ok || !ok || n == 0 || n > uint64(len(r.data)) || r.data[0] != 0xa8 {
		return fail()
	}
	base, err := decodeFeaturePlanMode(b, fp, r.data[:int(n)], true)
	if err != nil {
		return fail()
	}
	r.data = r.data[int(n):]
	r.key("intent")
	r.expect(4, 3)
	intent := &SSOBreakGlassConsumeIntent{IssuanceCommandID: identity.CommandID(r.string(22)),
		PreAuthID: identity.PreAuthTransactionID(r.string(22)), SessionID: identity.CommandID(r.string(22)),
		PolicyVersion: base.SSOBreakGlassPolicyVersion}
	r.key("profile")
	r.consume(cborText(ssoBreakGlassConsumePlanProfile))
	r.key("version")
	r.consume(cborUint(1))
	r.key("capability")
	r.expect(5, 7)
	r.key("purpose")
	r.consume(cborText(ssoBreakGlassConsumeID))
	p := &CapabilityPlan{Purpose: ssoBreakGlassConsumeID}
	r.key("max_uses")
	p.MaxUses = uint32(r.number(math.MaxUint32))
	r.key("expires_at")
	p.ExpiresAt = time.Unix(int64(r.number(253402300799)), 0).UTC()
	r.key("capability_id")
	p.CapabilityID = r.string(128)
	r.key("replay_digest")
	r.digest(&p.ReplayDigest)
	r.key("proof_fingerprint")
	r.digest(&p.ProofFingerprint)
	r.key("replay_key_version")
	p.ReplayKeyVersion = uint32(r.number(math.MaxUint32))
	intent.CapabilityID = p.CapabilityID
	r.key("contributor")
	owner := readFeaturePlanContributor(&r)
	if !r.ok || len(r.data) != 0 {
		return fail()
	}
	base.Capability = p
	base.SSOBreakGlassConsumption = intent
	base.Contributors = append(base.Contributors, owner)
	canonical, err := encodeSSOBreakGlassConsumePlan(b, fp, base)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return fail()
	}
	base.Digest = sha256.Sum256(encoded)
	return base, nil
}
