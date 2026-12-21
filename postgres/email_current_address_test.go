package postgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func currentAddressRequestPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	_, _, base := featurePlanFixture(t)
	binding := codecBinding()
	op := CurrentAddressChangeRequestOperation()
	binding.OperationID, binding.SchemaID = op.OperationID, op.SchemaID
	binding.RecordID, binding.ActorID = "old-email", identity.ActorID(binding.UserID)
	base.Feature = &FeatureRegistration{Operation: op, Contributor: ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}}
	base.Contributors[3] = base.Feature.Contributor
	base.SubjectType = "identifier"
	base.Lifecycle = &LifecyclePlan{EventType: "email.change-requested.v1", BeforeVersion: 3, AfterVersion: 3}
	base.Audits[0].EventType, base.Audits[0].RetentionClass = "identity.identifier.request_verification", "protected"
	base.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{5}}
	base.Contributors = append(base.Contributors, ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	final := base
	final.CapabilityIssuance = issuanceTestPlan()
	final.CapabilityIssuance.Grants[0].Purpose = "identity.email.change-request"
	final.Delivery = deliveryTestPlan()
	final.Delivery.Intents[0].Purpose = "identity.email.current-address-confirmation"
	final.Delivery.Intents[0].SubjectID = string(binding.UserID)
	final.Delivery.Intents[0].ExpiresAt = final.CapabilityIssuance.Grants[0].ExpiresAt
	final.Contributors = append(append([]ContributorDescriptor(nil), base.Contributors...), final.CapabilityIssuance.Contributor, final.Delivery.Contributor)
	return binding, base, final
}

type currentAddressRequestProbe struct {
	outputPreparationParticipant
	generations int
}

func (*currentAddressRequestProbe) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}
}
func (*currentAddressRequestProbe) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return invalidWork()
}
func (*currentAddressRequestProbe) ValidateCurrentAddressChangeRequest(identity.Command, CommandPlan) error {
	return nil
}
func (*currentAddressRequestProbe) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return nil
}
func (p *currentAddressRequestProbe) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	p.generations++
	return nil, nil
}

func TestCurrentAddressChangeRequestRequiresSameWorkFenceBeforeGeneration(t *testing.T) {
	binding, base, _ := currentAddressRequestPlanFixture(t)
	op := CurrentAddressChangeRequestOperation()
	owner := &currentAddressRequestProbe{outputPreparationParticipant: outputPreparationParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: op})
	plan := &admittedKernelPlan{registry: registry.state, binding: binding, feature: base.Feature, lifecycle: base.Lifecycle}
	work := Work{state: &workState{ctx: context.Background(), registry: registry.state, binding: binding, feature: base.Feature, lifecycle: &workLifecycle{plan: *base.Lifecycle}}}
	coordinator := &Coordinator{registry: registry}
	err = coordinator.invokeFeatureInputAdmission(t.Context(), work, command, plan)
	if err == nil {
		_, err = owner.GenerateFeaturePreparation(t.Context(), command, 1)
	}
	if err == nil || owner.generations != 0 || work.state.failed == nil {
		t.Fatal("old-address challenge generation passed without its same-Work recipient fence")
	}
}

func TestCurrentAddressChangeRequestBindsOriginalRecipientAndCandidate(t *testing.T) {
	binding, _, plan := currentAddressRequestPlanFixture(t)
	row := recipientRowFixture()
	row.tenant, row.user = string(binding.TenantID), string(binding.UserID)
	recipient, err := decodeRecipient(RecipientQuery{TenantID: binding.TenantID, UserID: binding.UserID, Kind: identity.IdentifierEmail, CanonicalValue: row.canonical.String, Eligibility: RecipientVerified}, row, "19", "23")
	if err != nil {
		t.Fatal(err)
	}
	binding.RecordID = string(recipient.Identifier.ID)
	plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion = recipient.Identifier.Version, recipient.Identifier.Version
	intent := [32]byte{17}
	fields, err := CurrentAddressChangeRequestFields(recipient, intent)
	if err != nil {
		t.Fatal(err)
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: CurrentAddressChangeRequestOperation(), Fields: fields})
	owner := &currentAddressRequestProbe{}
	state := &workState{binding: binding, featureInvocation: owner, featureApplying: true, featureApplyCommand: &command}
	payload := capability.Payload{Subject: string(binding.UserID), Tenant: string(binding.TenantID), Resource: binding.RecordID, CorrelationID: string(binding.CommandID), Operation: "identity.email.change-request", MaxUses: 1, ExpiresAt: plan.CapabilityIssuance.Grants[0].ExpiresAt, Caveats: currentAddressChangeRequestCaveats(recipient, intent)}
	if _, err := currentAddressChangeRequestSubject(state, plan, payload); err == nil {
		t.Fatal("declaration alone selected old-address authority")
	}
	state.currentAddressChangeRequest = &currentAddressChangeRequestAdmission{owner: owner, recipient: recipient, intent: intent}
	if got, err := currentAddressChangeRequestSubject(state, plan, payload); err != nil || got != binding.UserID {
		t.Fatal("exact fenced old-address issuance denied", err)
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"candidate intent":         func(p *capability.Payload) { p.Caveats["email.intent"] = hex.EncodeToString(make([]byte, 32)) },
		"new address proof":        func(p *capability.Payload) { p.Operation = "identity.identifier.verify" },
		"old identifier version":   func(p *capability.Payload) { p.Caveats["email.identifier-version"] = "12" },
		"old verification version": func(p *capability.Payload) { p.Caveats["email.verification-version"] = "99" },
		"foreign original request": func(p *capability.Payload) { p.CorrelationID = "other-command" },
		"foreign old address":      func(p *capability.Payload) { p.Resource = "new-email" },
		"foreign tenant":           func(p *capability.Payload) { p.Tenant = "another-tenant" },
		"renewed expiry":           func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"unsupported metadata":     func(p *capability.Payload) { p.Caveats["extra"] = "unsupported" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := payload
			changed.Caveats = currentAddressChangeRequestCaveats(recipient, intent)
			mutate(&changed)
			if _, err := currentAddressChangeRequestSubject(state, plan, changed); err == nil {
				t.Fatal("changed signed scope borrowed current-address admission")
			}
		})
	}
	state.featureApplying = false
	if _, err := currentAddressChangeRequestSubject(state, plan, payload); err == nil {
		t.Fatal("returned invocation retained address authority")
	}
	state.featureApplying = true
	state.featureInvocation = &currentAddressRequestProbe{}
	if _, err := currentAddressChangeRequestSubject(state, plan, payload); err == nil {
		t.Fatal("another owner borrowed original address admission")
	}
}

func TestCurrentAddressChangeRequestAdmission(t *testing.T) {
	binding, base, final := currentAddressRequestPlanFixture(t)
	if !validCurrentAddressChangeRequestPlan(binding, base, true) || !validCurrentAddressChangeRequestPlan(binding, final, false) || !preparationFinalDeclaration(binding, base, final) {
		t.Fatal("selected old-address challenge cannot retain its original declaration")
	}
	wire, err := encodeFeaturePlan(binding, [32]byte{1}, final)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(binding, [32]byte{1}, wire)
	if err != nil || decoded.Feature == nil || decoded.Feature.Operation != CurrentAddressChangeRequestOperation() || decoded.Lifecycle.BeforeVersion != decoded.Lifecycle.AfterVersion || decoded.Capability != nil || decoded.OTP != nil {
		t.Fatal("challenge issuance acquired mutation or consumption authority", err)
	}
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"legacy schema": func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaID = "identity.email.change-request.native-v1"
			p.Feature.Operation.SchemaID = b.SchemaID
		},
		"foreign actor": func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "another-user" },
		"candidate attach": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Lifecycle.EventType = "identifier.attached.v1"
			p.Lifecycle.BeforeVersion = 0
			p.Lifecycle.AfterVersion = 1
		},
		"advance old address": func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion++ },
		"missing counters":    func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = nil },
		"new address proof": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.identifier.verify"
		},
		"missing old delivery": func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = nil },
		"new address delivery": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery.Intents[0].Purpose = "identity.email.verification-request"
		},
		"different expiry": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery.Intents[0].ExpiresAt = p.Delivery.Intents[0].ExpiresAt.Add(1)
		},
		"permanent session": func(_ *identity.CommandBinding, p *CommandPlan) { p.SubjectType = "session" },
	} {
		t.Run(name, func(t *testing.T) {
			b, _, p := currentAddressRequestPlanFixture(t)
			mutate(&b, &p)
			if validCurrentAddressChangeRequestPlan(b, p, false) {
				t.Fatal("foreign or premature effect admitted")
			}
		})
	}
	legacy := binding
	legacy.SchemaID = "identity.email.change-request.native-v1"
	if _, err := decodeFeaturePlan(legacy, [32]byte{1}, wire); err == nil {
		t.Fatal("old-address challenge became legacy new-address attachment")
	}
	corrupt := bytes.Clone(wire)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := decodeFeaturePlan(binding, [32]byte{1}, corrupt); err == nil {
		t.Fatal("changed challenge declaration admitted")
	}
}

func TestCurrentAddressChangeRequestMetadataRequiresVerifiedPrimary(t *testing.T) {
	row := recipientRowFixture()
	recipient, err := decodeRecipient(RecipientQuery{TenantID: "tenant", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: row.canonical.String, Eligibility: RecipientVerified}, row, "19", "23")
	if err != nil {
		t.Fatal(err)
	}
	intent := [32]byte{17}
	if caveats, err := CurrentAddressChangeRequestCaveats(recipient, intent); err != nil || len(caveats) != 9 || caveats["email.profile"] != "management-current-address-v1" || caveats["email.confirm_operation"] != "identity.email.change-request" {
		t.Fatal("original current-address metadata unavailable", err)
	}
	for name, mutate := range map[string]func(*RecipientRecord, *[32]byte){
		"zero intent":       func(_ *RecipientRecord, d *[32]byte) { *d = [32]byte{} },
		"unbound subject":   func(r *RecipientRecord, _ *[32]byte) { r.Query.UserID = "" },
		"nonprimary":        func(r *RecipientRecord, _ *[32]byte) { r.Identifier.Primary = false },
		"wrong eligibility": func(r *RecipientRecord, _ *[32]byte) { r.Query.Eligibility = RecipientPendingOrVerified },
		"unverified": func(r *RecipientRecord, _ *[32]byte) {
			r.Identifier.Verified = false
			r.Verification.State = identity.VerificationPending
			r.Verification.VerifiedAt = time.Time{}
		},
		"exhausted version": func(r *RecipientRecord, _ *[32]byte) { r.Identifier.Version = ^uint64(0) },
	} {
		t.Run(name, func(t *testing.T) {
			changed, digest := recipient, intent
			mutate(&changed, &digest)
			if fields, err := CurrentAddressChangeRequestFields(changed, digest); err == nil || fields != nil {
				t.Fatal("ineligible current-address metadata admitted")
			}
			if caveats, err := CurrentAddressChangeRequestCaveats(changed, digest); err == nil || caveats != nil {
				t.Fatal("ineligible current-address signed scope admitted")
			}
		})
	}
}
