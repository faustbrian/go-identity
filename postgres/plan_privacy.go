package postgres

import (
	"bytes"
	"crypto/sha256"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Privacy request allocation has no lifecycle event or outbox effect. Its
// original command journal still freezes the audit and one-use input together;
// neither this declaration nor historical decoding grants execution authority.
func encodePrivacyExportRequestPlan(binding identity.CommandBinding, fingerprint [32]byte, plan CommandPlan) ([]byte, error) {
	if plan.SCIMReconcileApply != nil || plan.SCIMManagedReconcileWithdrawal != nil {
		return nil, invalidPlan()
	}
	if !validNativePrivacyCapabilityBinding(binding) || fingerprint == ([32]byte{}) || plan.Capability == nil || validateCapabilityPlan(binding, plan.Capability) != nil {
		return nil, invalidPlan()
	}
	if plan.SessionBearerSourceVersion != 0 || plan.OAuthAccountAccessTokenGeneration != 0 || plan.SCIMReconcileDryRunVersion != 0 ||
		plan.PhoneSignupRequestAcceptance || plan.PrivacyExportDownloadGeneration != 0 || plan.PrivacyExportCancellationVersion != 0 ||
		plan.SSOBreakGlassPolicyVersion != 0 || plan.SSOBreakGlassConsumption != nil || plan.SCIMBulkDenial != 0 || plan.SCIMUserUpdate != nil ||
		plan.APIKeyVerification != nil || plan.OrganizationInvitationOrigin != nil || plan.MFACompletion != nil || plan.MFAContinuation != nil ||
		plan.MagicLinkRegistration != nil || plan.PasskeyRegistration != nil || plan.SignupAcceptance || plan.SignupCaptchaRequired ||
		plan.MagicLinkRequestAcceptance || plan.IdentifierAdmission != nil || plan.Lifecycle != nil || plan.Delivery != nil ||
		plan.CapabilityIssuance != nil || plan.AccountLinkState != nil || plan.OTP != nil || plan.RiskEvidence != nil || plan.CaptchaEvidence != nil ||
		plan.CommandCounters != nil || plan.CaptchaReplayReservation || plan.CaptchaConfigurationSuccessor || plan.Feature != nil || plan.SubjectType != "" {
		return nil, invalidPlan()
	}
	// go-audit/postgres IdentityContributor.Descriptor (identity.go, source
	// 0b32cd90ece8) registers identity.security_audit, not legacy audit.records.
	want := privacyExportEffectDescriptors
	if len(plan.Contributors) != len(want) || len(plan.Audits) != 1 {
		return nil, invalidPlan()
	}
	contributors := make([][]byte, len(want))
	for i, descriptor := range want {
		if plan.Contributors[i] != descriptor {
			return nil, invalidPlan()
		}
		contributors[i] = cborMap(map[string][]byte{
			"owner": cborText(descriptor.Owner), "contract_id": cborText(descriptor.ContractID), "version": cborUint(uint64(descriptor.Version)),
		})
	}
	scope, err := privacyExportAuditScope(binding)
	if err != nil {
		return nil, invalidPlan()
	}
	audit := plan.Audits[0]
	if audit.EventType != privacyExportRequestAuditAction || audit.SchemaVersion != 1 || audit.EventIndex != 0 || audit.BindingDigest != scope ||
		audit.RetentionPolicyVersion == 0 || audit.RequiredRecordCount != 1 || audit.MaxRecordBytes != 16384 || audit.MaxAggregateBytes != 16384 ||
		!audit.Required || audit.RetentionClass != "" {
		return nil, invalidPlan()
	}
	event := cborMap(map[string][]byte{
		"event_type": cborText(audit.EventType), "schema_version": cborUint(uint64(audit.SchemaVersion)),
		"event_index": cborUint(uint64(audit.EventIndex)), "binding_digest": cborBytes(audit.BindingDigest[:]),
		"retention_policy_version": cborUint(audit.RetentionPolicyVersion), "required_record_count": cborUint(uint64(audit.RequiredRecordCount)),
		"max_record_bytes": cborUint(uint64(audit.MaxRecordBytes)), "max_aggregate_bytes": cborUint(uint64(audit.MaxAggregateBytes)), "required": cborBool(audit.Required),
	})
	encoded := cborMap(map[string][]byte{
		"profile": cborText("identity-privacy-export-plan-v1"), "binding": cborMap(commandScope(binding)), "fingerprint": cborBytes(fingerprint[:]),
		"contributors": cborArray(contributors), "audits": cborArray([][]byte{event}), "capability": encodeCapabilityPlan(plan.Capability),
	})
	if len(encoded) > 65536 {
		return nil, invalidPlan()
	}
	return encoded, nil
}

func decodePrivacyExportRequestPlan(binding identity.CommandBinding, fingerprint [32]byte, wire []byte) (CommandPlan, error) {
	fail := func() (CommandPlan, error) { return CommandPlan{}, identity.UnavailableError{} }
	if len(wire) == 0 || len(wire) > 65536 || fingerprint == ([32]byte{}) || !validNativePrivacyCapabilityBinding(binding) {
		return fail()
	}
	r := planReader{attributeReader: attributeReader{data: wire}, ok: true}
	r.expect(5, 6)
	r.key("audits")
	r.expect(4, 1)
	r.expect(5, 9)
	var audit AuditPlan
	r.key("required")
	r.consume(cborBool(true))
	audit.Required = true
	r.key("event_type")
	audit.EventType = r.string(128)
	r.key("event_index")
	audit.EventIndex = uint16(r.number(math.MaxUint16))
	r.key("binding_digest")
	r.digest(&audit.BindingDigest)
	r.key("schema_version")
	audit.SchemaVersion = uint32(r.number(math.MaxUint32))
	r.key("max_record_bytes")
	audit.MaxRecordBytes = uint32(r.number(math.MaxUint32))
	r.key("max_aggregate_bytes")
	audit.MaxAggregateBytes = uint32(r.number(math.MaxUint32))
	r.key("required_record_count")
	audit.RequiredRecordCount = uint16(r.number(math.MaxUint16))
	r.key("retention_policy_version")
	audit.RetentionPolicyVersion = r.number(math.MaxUint64)
	r.key("binding")
	r.consume(cborMap(commandScope(binding)))
	r.key("profile")
	r.consume(cborText("identity-privacy-export-plan-v1"))
	r.key("capability")
	r.expect(5, 7)
	capability := &CapabilityPlan{Purpose: privacyExportRequestOperation}
	r.key("purpose")
	r.consume(cborText(privacyExportRequestOperation))
	r.key("max_uses")
	capability.MaxUses = uint32(r.number(math.MaxUint32))
	r.key("expires_at")
	capability.ExpiresAt = time.Unix(int64(r.number(253402300799)), 0).UTC()
	r.key("capability_id")
	capability.CapabilityID = r.string(256)
	r.key("replay_digest")
	r.digest(&capability.ReplayDigest)
	r.key("proof_fingerprint")
	r.digest(&capability.ProofFingerprint)
	r.key("replay_key_version")
	capability.ReplayKeyVersion = uint32(r.number(math.MaxUint32))
	r.key("fingerprint")
	r.consume(cborBytes(fingerprint[:]))
	r.key("contributors")
	r.expect(4, 3)
	plan := CommandPlan{Audits: []AuditPlan{audit}, Capability: capability, Contributors: make([]ContributorDescriptor, 3)}
	for i := range plan.Contributors {
		plan.Contributors[i] = readFeaturePlanContributor(&r)
	}
	if !r.ok || len(r.data) != 0 {
		return fail()
	}
	canonical, err := encodePrivacyExportRequestPlan(binding, fingerprint, plan)
	if err != nil || !bytes.Equal(canonical, wire) {
		return fail()
	}
	plan.Digest = sha256.Sum256(wire)
	return plan, nil
}
