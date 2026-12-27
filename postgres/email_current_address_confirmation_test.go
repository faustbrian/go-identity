package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func currentAddressConfirmationPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, base, final := currentAddressRequestPlanFixture(t)
	op := identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: "identity.email.change-request.current-confirm-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	b.SchemaID, b.RecordID = op.SchemaID, "pending-email"
	base.Feature = &FeatureRegistration{Operation: op, Contributor: base.Feature.Contributor}
	base.Lifecycle = &LifecyclePlan{EventType: "identifier.attached.v1", AfterVersion: 1}
	base.Capability = &CapabilityPlan{Purpose: "identity.email.change-request", MaxUses: 1, ExpiresAt: final.CapabilityIssuance.Grants[0].ExpiresAt, CapabilityID: "old-address-proof", ReplayDigest: [32]byte{1}, ProofFingerprint: [32]byte{2}, ReplayKeyVersion: 1}
	base.Contributors = append(base.Contributors, ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1})
	final.Feature, final.Lifecycle, final.Capability = base.Feature, base.Lifecycle, base.Capability
	final.CapabilityIssuance.Grants[0].Purpose = "identity.identifier.verify"
	final.Delivery.Intents[0].Purpose = "identity.email.verification-request"
	final.Contributors = append(append([]ContributorDescriptor(nil), base.Contributors...), final.CapabilityIssuance.Contributor, final.Delivery.Contributor)
	return b, base, final
}

type currentAddressConfirmationMapper struct {
	emailAttachmentMapperFixture
	FeaturePreparationContributor
	original CurrentAddressChangeConfirmationIntent
}

type currentAddressConfirmationRegistryProbe struct {
	currentAddressRequestProbe
	mapping currentAddressConfirmationMapper
}

func (p *currentAddressConfirmationRegistryProbe) EmailAttachment(identity.Command) (EmailAttachmentIntent, *EmailAttachmentDomain, error) {
	return p.mapping.intent, p.mapping.domain, nil
}

func (p *currentAddressConfirmationRegistryProbe) CurrentAddressChangeConfirmation(identity.Command) (CurrentAddressChangeConfirmationIntent, error) {
	return p.mapping.original, nil
}

func (p currentAddressConfirmationMapper) CurrentAddressChangeConfirmation(identity.Command) (CurrentAddressChangeConfirmationIntent, error) {
	return p.original, nil
}

func currentAddressConfirmationCommandFixture(t *testing.T) (currentAddressConfirmationMapper, identity.Command, CommandPlan) {
	t.Helper()
	b, _, plan := currentAddressConfirmationPlanFixture(t)
	row := recipientRowFixture()
	row.tenant, row.user = string(b.TenantID), string(b.UserID)
	r, err := decodeRecipient(RecipientQuery{TenantID: b.TenantID, UserID: b.UserID, Kind: identity.IdentifierEmail, CanonicalValue: row.canonical.String, Eligibility: RecipientVerified}, row, "19", "23")
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	original := CurrentAddressChangeConfirmationIntent{RequestCommandID: id, Previous: r, CandidateIntent: [32]byte{17}}
	intent := EmailAttachmentIntent{Change: identity.IdentifierChange{TenantID: b.TenantID, UserID: b.UserID, ID: identity.IdentifierID(b.RecordID), Action: identity.IdentifierAttach, Kind: identity.IdentifierEmail, CanonicalValue: "candidate@example.test", ExpectedUserVersion: r.User.Version, ExpectedAuthorityVersion: r.IdentifierAuthorityVersion}, ComparisonProfile: "email-v1", Previous: ManagedEmailPrevious{ID: r.Identifier.ID, CanonicalAddress: r.Identifier.CanonicalValue, IdentifierVersion: r.Identifier.Version, VerificationVersion: r.Verification.Version, Primary: true}}
	mapper := currentAddressConfirmationMapper{emailAttachmentMapperFixture: emailAttachmentMapperFixture{intent: intent, domain: &EmailAttachmentDomain{repository: &Repository{}, comparison: "email-v1", reuse: identifierMutationPolicy{currentKeyVersion: 1, keys: map[uint32][32]byte{1: {7}}}}}, original: original}
	fields, err := EmailAttachmentFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	oldFields, err := CurrentAddressChangeConfirmationFields(original)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: b, Operation: plan.Feature.Operation, Fields: append(fields, oldFields...)}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	return mapper, command, plan
}

func TestCurrentAddressChangeConfirmationBindsOriginalOldAndCandidate(t *testing.T) {
	mapper, command, plan := currentAddressConfirmationCommandFixture(t)
	if _, _, err := emailAttachmentCommand(mapper, command, plan); err != nil {
		t.Fatal("exact native original request could not continue", err)
	}
	for name, mutate := range map[string]func(*currentAddressConfirmationMapper){
		"wrong new address":         func(p *currentAddressConfirmationMapper) { p.intent.Change.CanonicalValue = "replacement@example.test" },
		"wrong candidate id":        func(p *currentAddressConfirmationMapper) { p.intent.Change.ID = "other-candidate" },
		"foreign tenant":            func(p *currentAddressConfirmationMapper) { p.original.Previous.Query.TenantID = "other-tenant" },
		"foreign user":              func(p *currentAddressConfirmationMapper) { p.original.Previous.Query.UserID = "other-user" },
		"old identifier version":    func(p *currentAddressConfirmationMapper) { p.original.Previous.Identifier.Version++ },
		"old verification version":  func(p *currentAddressConfirmationMapper) { p.original.Previous.Verification.Version++ },
		"candidate intent":          func(p *currentAddressConfirmationMapper) { p.original.CandidateIntent[0]++ },
		"original request":          func(p *currentAddressConfirmationMapper) { p.original.RequestCommandID = "AAAAAAAAAAAAAAAAAAAACA" },
		"old nonprimary":            func(p *currentAddressConfirmationMapper) { p.original.Previous.Identifier.Primary = false },
		"initial primary exception": func(p *currentAddressConfirmationMapper) { p.intent.Previous.AllowInitialPrimary = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := mapper
			mutate(&p)
			if _, _, err := emailAttachmentCommand(p, command, plan); err == nil {
				t.Fatal("replacement borrowed old-address proof custody")
			}
		})
	}
	if _, _, err := emailAttachmentCommand(mapper.emailAttachmentMapperFixture, command, plan); err == nil {
		t.Fatal("old attachment adapter silently ignored selected proof scope")
	}
	if _, err := mapper.original.MarshalJSON(); err == nil || !bytes.Contains([]byte(fmt.Sprintf("%#v", mapper.original)), []byte("redacted")) {
		t.Fatal("original candidate commitment disclosed")
	}
}

func TestCurrentAddressChangeConfirmationCannotStageChildBeforeOldProof(t *testing.T) {
	b, _, plan := currentAddressConfirmationPlanFixture(t)
	g := plan.CapabilityIssuance.Grants[0]
	now := g.ExpiresAt.Add(-time.Hour)
	payload := capability.Payload{Version: 1, Issuer: "https://identity.example.test", Audiences: []string{"identity"}, ID: g.CapabilityID, Subject: string(b.UserID), Tenant: string(b.TenantID), Resource: b.RecordID, CorrelationID: b.CorrelationID, Operation: string(g.Purpose), MaxUses: 1, IssuedAt: now, NotBefore: now, ExpiresAt: g.ExpiresAt, Caveats: map[string]string{"email.profile": "management-v1", "email.confirm_operation": "identity.email.change-confirm"}}
	grant := recordGrantAt(t, payload, "current-confirm-child", capability.DefaultLimits(), now)
	plan.CapabilityIssuance.Grants[0].ProofFingerprint = grant.EnvelopeDigest()
	owner := &issuancePlanProbe{}
	w := Work{state: &workState{issuableUser: func(context.Context, identity.TenantID, string) error { return nil }, ctx: context.Background(), binding: b, feature: plan.Feature, issuance: &workIssuance{plan: plan.CapabilityIssuance, staged: make([]bool, 1), grants: make([]capability.Grant, 1)}}}
	w.state.execution = &domainExecution{reservation: &reservationState{plan: &admittedKernelPlan{contributors: []registeredContributor{{descriptor: owner.Descriptor(), contributor: owner}}}}}
	if err := w.StageCapabilityIssuanceFor(owner, 0, grant); err == nil || w.state.issuance.staged[0] || w.state.failed == nil {
		t.Fatal("new-address verification staged without same-Work old-proof consumption")
	}
	mapper, command, _ := currentAddressConfirmationCommandFixture(t)
	w.state.failed = nil
	w.state.featureApplying, w.state.featureApplyCommand, w.state.featureInvocation = true, &command, mapper
	w.state.emailAttachment = &emailAttachmentProgress{intent: mapper.intent, currentAddress: &mapper.original, proofConsumed: true}
	if err := w.StageCapabilityIssuanceFor(owner, 0, grant); err != nil || !w.state.issuance.staged[0] {
		t.Fatal("same-Work old-proof admission could not stage its candidate verification", err)
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"wrong candidate":     func(p *capability.Payload) { p.Resource = "other-candidate" },
		"foreign correlation": func(p *capability.Payload) { p.CorrelationID = "other-correlation" },
		"verification only": func(p *capability.Payload) {
			p.Caveats["email.confirm_operation"] = "identity.email.verification-confirm"
		},
		"wrong profile": func(p *capability.Payload) { p.Caveats["email.profile"] = "registration-v1" },
	} {
		t.Run(name, func(t *testing.T) {
			p := payload
			p.Caveats = map[string]string{"email.profile": "management-v1", "email.confirm_operation": "identity.email.change-confirm"}
			mutate(&p)
			if _, err := currentAddressChangeConfirmationIssuanceSubject(w.state, p); err == nil {
				t.Fatal("consumed old proof authorized unrelated child issuance")
			}
		})
	}
}

func TestCurrentAddressChangeConfirmationProofFailureClosesAttachmentGate(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("proof failure=", fail), func(t *testing.T) {
			participant := &capabilityExecutionProbe{}
			if fail {
				participant.failure = identity.ForbiddenError{}
			}
			c, w := capabilityDomainFixture(t, participant)
			op := CurrentAddressChangeConfirmationOperation()
			w.state.feature = &FeatureRegistration{Operation: op, Contributor: ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}}
			w.state.emailAttachment = &emailAttachmentProgress{currentAddress: &CurrentAddressChangeConfirmationIntent{}}
			err := c.applyCurrentAddressChangeConfirmationProof(t.Context(), w)
			progress := w.state.emailAttachment
			if fail {
				if err == nil || w.usable() == nil || progress.proofConsumed || progress.applied || progress.proofFinalized {
					t.Fatal("failed provisional proof left attachment or issuance authority")
				}
				if err := applyEmailAttachment(t.Context(), w); err == nil || progress.applied {
					t.Fatal("failed old proof reached candidate mutation")
				}
				return
			}
			if err != nil || !progress.proofConsumed || progress.proofFinalized || progress.applied {
				t.Fatal("old proof did not remain provisional before attachment", err)
			}
			// Simulate the existing directory owner's successful mutation here;
			// this unit proves participant custody, not durable PostgreSQL atomicity.
			progress.applied = true
			if err := c.finalizeCurrentAddressChangeConfirmation(w); err != nil || !progress.proofFinalized {
				t.Fatal("applied candidate did not finalize its original proof", err)
			}
			if _, err := participant.apply.Binding(participant); err == nil {
				t.Fatal("retained consumption handle escaped invocation")
			}
			if err := c.finalizeCurrentAddressChangeConfirmation(w); err == nil {
				t.Fatal("old proof finalized twice")
			}
		})
	}
}

func TestCurrentAddressChangeConfirmationRequiresOriginalPreparedCustody(t *testing.T) {
	c, w := capabilityDomainFixture(t, &capabilityExecutionProbe{})
	r := w.state.execution.reservation
	r.plan.feature = &FeatureRegistration{Operation: CurrentAddressChangeConfirmationOperation(), Contributor: ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}}
	if err := c.checkPreparedAdmission(w); err == nil {
		t.Fatal("direct execution skipped the original retained candidate custody")
	}
	r.executionRequest = &claimRequest{}
	r.preparation = &retainedFeaturePreparation{generation: 1, ciphertext: []byte("synthetic-encrypted-original")}
	if err := c.checkPreparedAdmission(w); err != nil {
		t.Fatal("original prepared command custody denied", err)
	}
}

func TestCurrentAddressChangeConfirmationUsesExistingPreparationAndFinalRegistry(t *testing.T) {
	c, _, _ := coordinatorFixture(t)
	b, base, final := currentAddressConfirmationPlanFixture(t)
	mapper, command, _ := currentAddressConfirmationCommandFixture(t)
	owner := &currentAddressConfirmationRegistryProbe{currentAddressRequestProbe: currentAddressRequestProbe{outputPreparationParticipant: outputPreparationParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{base.Feature.Operation}}}}, mapping: mapper}
	registry, err := NewContributorRegistry([]Contributor{&Repository{}, &sessionTokenCapabilityAudit{planAuditContributor{registryContributor{base.Contributors[1]}}}, &sessionTokenCapabilityLifecycle{planLifecycleContributor{registryContributor{base.Contributors[2]}}}, owner, &sessionTokenCapabilityCounter{}, &capabilityExecutionProbe{}, &issuancePlanProbe{}, &deliveryPlanProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	base.Contributors, final.Contributors = registry.Descriptors()[:6], registry.Descriptors()
	seed, err := securityMutationAudit(t.Context(), b, 0, 1, time.Unix(1700000000, 0).UTC(), "committed", base.Audits[0].EventType, base.SubjectType, b.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	base.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, base.Feature.Operation, base.SubjectType, seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PrepareFeaturePreparationPlan(command, base); err != nil {
		t.Fatal("original old proof cannot enter the existing preparation owner", err)
	}
	if _, err := c.PrepareCommandPlan(b, command, final); err != nil {
		t.Fatal("selected final participant set cannot enter existing native execution", err)
	}
	if _, err := c.PrepareCommandPlan(b, command, base); err == nil {
		t.Fatal("preparation declaration escaped without prospective verification output")
	}
}

func TestCurrentAddressChangeConfirmationCodecRejectsForeignAndRecursiveHistory(t *testing.T) {
	b, _, p := currentAddressConfirmationPlanFixture(t)
	wire, err := encodeFeaturePlan(b, [32]byte{9}, p)
	if err != nil {
		t.Fatal(err)
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(b, [32]byte{9}, wire[:i]); err == nil {
			t.Fatal("truncated current-address declaration admitted")
		}
	}
	for _, schema := range []string{CurrentAddressChangeRequestOperation().SchemaID, "identity.email.change-request.native-v1", managedEmailChangeOperation().SchemaID} {
		foreign := b
		foreign.SchemaID = schema
		if _, err := decodeFeaturePlan(foreign, [32]byte{9}, wire); err == nil {
			t.Fatal("old proof reinterpreted under another email schema")
		}
	}
	owner := p.Contributors[5]
	nested := cborMap(map[string][]byte{"base": cborBytes(wire), "profile": cborText(currentAddressConfirmationProofProfile), "version": cborUint(1), "capability": encodeCapabilityPlan(p.Capability), "contributor": cborMap(map[string][]byte{"owner": cborText(owner.Owner), "contract_id": cborText(owner.ContractID), "version": cborUint(uint64(owner.Version))})})
	if _, err := decodeFeaturePlan(b, [32]byte{9}, nested); err == nil {
		t.Fatal("nested proof escaped fixed-depth current-confirm grammar")
	}
	for _, mutate := range []func(*CommandPlan){
		func(p *CommandPlan) { p.Capability = nil },
		func(p *CommandPlan) { p.Capability.Purpose = "identity.identifier.verify" },
		func(p *CommandPlan) { p.Capability.ExpiresAt = p.Capability.ExpiresAt.Add(time.Microsecond) },
		func(p *CommandPlan) { p.Feature.Operation.SchemaVersion++ },
		func(p *CommandPlan) { p.Contributors = nil },
		func(p *CommandPlan) { p.Contributors[5].ContractID = "foreign" },
		func(p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
	} {
		changed := p
		proof, registration := *p.Capability, *p.Feature
		changed.Capability, changed.Feature = &proof, &registration
		changed.Contributors = append([]ContributorDescriptor(nil), p.Contributors...)
		mutate(&changed)
		if _, err := encodeFeaturePlan(b, [32]byte{9}, changed); err == nil {
			t.Fatal("foreign or incomplete selected continuation declared")
		}
	}
}

func TestCurrentAddressChangeConfirmationSelectedOrigins(t *testing.T) {
	owner := ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}
	for _, selected := range []struct {
		op      identity.FeatureOperation
		confirm string
	}{
		{CurrentAddressChangeRequestOperation(), "identity.email.change-request"},
		{CurrentAddressChangeConfirmationOperation(), "identity.email.change-confirm"},
	} {
		f := FeatureRegistration{Contributor: owner, Operation: selected.op}
		if !managedEmailOriginOperation(f, selected.confirm) {
			t.Fatal("selected confirmation cannot read its own original retained request")
		}
		for _, wrong := range []string{"identity.email.verification-confirm", "identity.otp.email-change-request", "identity.email.address-remove"} {
			if managedEmailOriginOperation(f, wrong) {
				t.Fatal("selected original disclosed to another action")
			}
		}
		f.Contributor.ContractID = "foreign"
		if managedEmailOriginOperation(f, selected.confirm) {
			t.Fatal("foreign native owner read selected original")
		}
	}
}

func TestCurrentAddressChangeConfirmationRetainsOldProofAndOnlyAddsVerification(t *testing.T) {
	b, original, final := currentAddressConfirmationPlanFixture(t)
	for _, plan := range []CommandPlan{original, final} {
		wire, err := encodeFeaturePlan(b, [32]byte{9}, plan)
		if err != nil {
			t.Fatal("selected current-address continuation cannot retain its original proof", err)
		}
		decoded, err := decodeFeaturePlan(b, [32]byte{9}, wire)
		if err != nil || decoded.Capability == nil || *decoded.Capability != *original.Capability {
			t.Fatal("original old-address proof changed during retained-plan round trip", err)
		}
		canonical, err := encodeFeaturePlan(b, [32]byte{9}, decoded)
		if err != nil || !bytes.Equal(canonical, wire) {
			t.Fatal("continuation plan did not retain canonical bytes", err)
		}
	}
	if preparationProtected(original) || !preparationFinalDeclaration(b, original, final) {
		t.Fatal("exact original proof cannot accompany prospective new-address verification")
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"changed original":       func(p *CommandPlan) { p.Capability.ProofFingerprint[0]++ },
		"renewed old proof":      func(p *CommandPlan) { p.Capability.ExpiresAt = p.Capability.ExpiresAt.Add(time.Second) },
		"new proof as old proof": func(p *CommandPlan) { p.Capability.Purpose = "identity.identifier.verify" },
		"missing old proof":      func(p *CommandPlan) { p.Capability = nil },
		"permanent authority":    func(p *CommandPlan) { p.CapabilityIssuance.Grants[0].Purpose = "identity.session.issue" },
		"missing delivery":       func(p *CommandPlan) { p.Delivery = nil },
		"foreign delivery":       func(p *CommandPlan) { p.Delivery.Intents[0].SubjectID = "other-user" },
		"changed lifecycle":      func(p *CommandPlan) { p.Lifecycle.EventType = "identifier.primary-changed.v1" },
	} {
		t.Run(name, func(t *testing.T) {
			p := final
			proof, life := *final.Capability, *final.Lifecycle
			p.Capability, p.Lifecycle = &proof, &life
			p.CapabilityIssuance, p.Delivery = cloneCapabilityIssuancePlan(final.CapabilityIssuance), cloneDeliveryPlan(final.Delivery)
			mutate(&p)
			if preparationFinalDeclaration(b, original, p) {
				t.Fatal("preparation substituted original proof, authority or candidate lifecycle")
			}
		})
	}
}

func FuzzCurrentAddressChangeConfirmationRetainedPlan(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xa5})
	f.Fuzz(func(t *testing.T, data []byte) {
		b, _, p := currentAddressConfirmationPlanFixture(t)
		if len(data) == 0 {
			var err error
			data, err = encodeFeaturePlan(b, [32]byte{9}, p)
			if err != nil {
				t.Fatal(err)
			}
		}
		decoded, err := decodeFeaturePlan(b, [32]byte{9}, data)
		if err != nil {
			return
		}
		canonical, err := encodeFeaturePlan(b, [32]byte{9}, decoded)
		if err != nil || !bytes.Equal(canonical, data) || decoded.Capability == nil || decoded.Capability.Purpose != "identity.email.change-request" {
			t.Fatal("retained decoder accepted noncanonical or foreign-proof input")
		}
	})
}
