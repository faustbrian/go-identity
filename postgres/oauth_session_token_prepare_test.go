package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

func sessionTokenProofPreparationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token-prepare", SchemaID: "identity.oauth-server.session-token-prepare.native-session-access-proof-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type sessionTokenProofPreparationFeature struct{ sessionTokenCapabilityFeature }

func (*sessionTokenProofPreparationFeature) ValidateFeaturePreparation(identity.Command, CommandPlan) error {
	return nil
}

func (*sessionTokenProofPreparationFeature) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return invalidWork()
}

func (*sessionTokenProofPreparationFeature) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, invalidPreparation()
}

func (*sessionTokenProofPreparationFeature) RestoreFeaturePreparation(context.Context, identity.Command, uint64, []byte) (identity.Command, CommandPlan, error) {
	return identity.Command{}, CommandPlan{}, invalidPreparation()
}

func sessionTokenProofPreparationFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, p := sessionTokenCapabilityFixture(t)
	op := sessionTokenProofPreparationOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	p.Feature.Operation = op
	p.Capability = nil
	p.Contributors = p.Contributors[:5]
	p.Audits[0].BindingDigest = securityAuditScopeDigest(b, &op, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	final := p
	feature, lifecycle, counters := *p.Feature, *p.Lifecycle, *p.CommandCounters
	final.Feature, final.Lifecycle, final.CommandCounters = &feature, &lifecycle, &counters
	final.Audits = append([]AuditPlan(nil), p.Audits...)
	final.CapabilityIssuance = issuanceTestPlan()
	final.CapabilityIssuance.Grants[0].Purpose = "identity.oauth-server.session-token"
	final.Contributors = append(append([]ContributorDescriptor(nil), p.Contributors...), final.CapabilityIssuance.Contributor)
	return b, p, final
}

func sessionTokenProofPreparationRegistry(t *testing.T, p CommandPlan, finalCheck bool) *ContributorRegistry {
	t.Helper()
	owner := sessionTokenCapabilityFeature{scopeFeatureParticipant{operations: []identity.FeatureOperation{p.Feature.Operation}}}
	var phase Contributor = &sessionTokenProofPreparationFeature{owner}
	if finalCheck {
		phase = &sessionTokenCapabilityFinalFeature{owner}
	}
	r, err := NewContributorRegistry([]Contributor{&Repository{},
		&sessionTokenCapabilityAudit{planAuditContributor{registryContributor{p.Contributors[1]}}},
		&sessionTokenCapabilityLifecycle{planLifecycleContributor{registryContributor{p.Contributors[2]}}},
		phase, &sessionTokenCapabilityCounter{}, &issuancePlanProbe{}})
	if err != nil {
		t.Fatal("native session proof preparation registry", err)
	}
	return r
}

func TestOAuthSessionTokenPrepareRequiresExactNativeOwner(t *testing.T) {
	for name, change := range map[string]func(*identity.FeatureOperation, *ContributorDescriptor){
		"exact":            func(*identity.FeatureOperation, *ContributorDescriptor) {},
		"same-owner alias": func(_ *identity.FeatureOperation, d *ContributorDescriptor) { d.Owner = "oauth-server/oidc/postgres" },
		"foreign contract": func(_ *identity.FeatureOperation, d *ContributorDescriptor) { d.ContractID = "other" },
		"future contract":  func(_ *identity.FeatureOperation, d *ContributorDescriptor) { d.Version++ },
		"schema alias":     func(op *identity.FeatureOperation, _ *ContributorDescriptor) { op.SchemaID = "generic" },
		"future schema":    func(op *identity.FeatureOperation, _ *ContributorDescriptor) { op.SchemaVersion++ },
		"owner alias":      func(op *identity.FeatureOperation, _ *ContributorDescriptor) { op.Owner = "oauth-server" },
		"anonymous": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"no record": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.RecordRequirement = identity.FeatureRecordOmitted
		},
		"version alias": func(op *identity.FeatureOperation, _ *ContributorDescriptor) {
			op.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		},
	} {
		t.Run(name, func(t *testing.T) {
			op := sessionTokenProofPreparationOperation()
			d := (&sessionTokenCapabilityFeature{}).Descriptor()
			change(&op, &d)
			owner := &featureRegistryContributor{descriptor: d, operations: []identity.FeatureOperation{op}}
			r, err := NewContributorRegistry([]Contributor{owner})
			if name != "exact" {
				if err == nil || r != nil {
					t.Fatal("non-native session proof registration admitted")
				}
				return
			}
			if err != nil {
				t.Fatal("native session proof registration rejected", err)
			}
			entry, err := r.selectFeatureOperation(FeatureRegistration{Contributor: d, Operation: op})
			if err != nil || entry.contributor != owner {
				t.Fatal("native session proof dispatch changed owner", err)
			}
		})
	}
}

func TestOAuthSessionTokenPrepareRetainsOriginalCountersAndAddsOnlyItsProof(t *testing.T) {
	b, original, final := sessionTokenProofPreparationFixture(t)
	if !preparationRetainsDeclaration(original) {
		t.Fatal("privileged admission was not retained")
	}
	if !preparationFinalDeclaration(b, original, final) {
		t.Error("native preparation cannot attach its sole one-use session proof")
	}
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"no issuance": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance = nil
			p.Contributors = p.Contributors[:5]
		},
		"wrong purpose": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.oauth.callback"
		},
		"multiple grants": func(_ *identity.CommandBinding, p *CommandPlan) {
			other := p.CapabilityIssuance.Grants[0]
			other.CapabilityID, other.ReplayDigest = "second-proof", [32]byte{9}
			p.CapabilityIssuance.Grants = append(p.CapabilityIssuance.Grants, other)
		},
		"reusable grant": func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance.Grants[0].MaxUses++ },
		"recipient grant": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.RegistrationUserID = "other-user"
		},
		"issuer alias": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Contributor.ContractID = "capability.one-use"
			p.Contributors[5] = p.CapabilityIssuance.Contributor
		},
		"schema alias":            func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Operation.SchemaID = "generic" },
		"missing counters":        func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters = nil },
		"counter policy mutation": func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters.PolicyVersion++ },
		"counter digest mutation": func(_ *identity.CommandBinding, p *CommandPlan) { p.CommandCounters.Fingerprint[0]++ },
		"foreign actor":           func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other-user" },
		"consumption":             func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"OTP":                     func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
		"delivery":                func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = deliveryTestPlan() },
		"changed audit":           func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventType = "other.event" },
		"changed lifecycle":       func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "other.event.v1" },
	} {
		t.Run(name, func(t *testing.T) {
			binding, initial, changed := sessionTokenProofPreparationFixture(t)
			change(&binding, &changed)
			if preparationFinalDeclaration(binding, initial, changed) {
				t.Fatal("session proof preparation changed its frozen authority or effects")
			}
		})
	}
}

func TestOAuthSessionTokenPrepareAdmitsOnlyCodeFreeOriginalAndFinalCheckedIssuance(t *testing.T) {
	b, original, final := sessionTokenProofPreparationFixture(t)
	c, _, _ := coordinatorFixture(t)
	c.registry = sessionTokenProofPreparationRegistry(t, original, true)
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: original.Feature.Operation})
	prepared, err := c.PrepareFeaturePreparationPlan(command, original)
	if err != nil || prepared.CapabilityIssuance != nil || prepared.CommandCounters == nil || *prepared.CommandCounters != *original.CommandCounters {
		t.Fatal("code-free native origin cannot retain its original protected admission", err)
	}
	if _, err := c.PrepareFeaturePreparationPlan(command, final); err == nil {
		t.Fatal("already-issued origin restarted preparation")
	}
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"missing counters": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CommandCounters = nil
			p.Contributors = p.Contributors[:4]
		},
		"foreign actor": func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other-user" },
		"consumption":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"OTP":           func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
	} {
		t.Run(name, func(t *testing.T) {
			binding, initial, _ := sessionTokenProofPreparationFixture(t)
			change(&binding, &initial)
			input := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: initial.Feature.Operation})
			if _, err := c.PrepareFeaturePreparationPlan(input, initial); err == nil {
				t.Fatal("unprotected or foreign origin admitted")
			}
		})
	}
	if _, err := c.PrepareCommandPlan(b, command, original); err == nil {
		t.Error("issuance-free origin entered ordinary execution")
	}
	for _, finalCheck := range []bool{false, true} {
		r := sessionTokenProofPreparationRegistry(t, original, finalCheck)
		for _, preparation := range []bool{false, true} {
			plan := final
			if preparation {
				plan = original
			}
			plan.Digest, err = FeaturePlanDigest(b, [32]byte{1}, plan)
			if err != nil {
				t.Fatal("native origin declaration cannot freeze", err)
			}
			admitted, err := r.admitFeaturePlanMode(b, [32]byte{1}, plan, preparation)
			if finalCheck && (err != nil || admitted == nil) {
				t.Errorf("native origin mode %t rejected: %v", preparation, err)
			}
			if !finalCheck && (err == nil || admitted != nil) {
				t.Error("native origin omitted final authority recheck")
			}
		}
	}
	if err := validateFeatureCommand(&sessionTokenCapabilityFinalFeature{}, command, final); err != nil {
		t.Fatal("exact native origin failed final validation", err)
	}
	if err := validateFeatureCommand(&sessionTokenProofPreparationFeature{}, command, final); err == nil {
		t.Fatal("native origin final validation omitted commit authority")
	}
}
