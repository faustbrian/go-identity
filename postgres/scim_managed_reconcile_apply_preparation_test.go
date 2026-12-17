package postgres

import (
	"context"
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func scimApplyPreparationFixture(t *testing.T) (identity.CommandBinding, identity.Command, CommandPlan, []byte) {
	t.Helper()
	r := SCIMManagedReconcileApplyRegistration()
	b := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABA", TenantID: "AAAAAAAAAAAAAAAAAAAAAg", UserID: "AAAAAAAAAAAAAAAAAAAABQ",
		ActorID: "AAAAAAAAAAAAAAAAAAAABQ", ActorKind: authorization.SubjectUser, RecordID: "AAAAAAAAAAAAAAAAAAAAAQ",
		OperationID: r.Operation.OperationID, SchemaID: r.Operation.SchemaID, SchemaVersion: 1,
		PolicyID: "reconcile-policy", PolicyVersion: 3, CorrelationID: "AAAAAAAAAAAAAAAAAAAABA",
	}
	wire := []byte("immutable-selected-membership-withdrawal")
	selected := &SCIMManagedReconcileApplyPlan{ConnectionVersion: 7, OrganizationID: "AAAAAAAAAAAAAAAAAAAAAw",
		ChildCommandID: "AAAAAAAAAAAAAAAAAAAABg", ChildUserID: "AAAAAAAAAAAAAAAAAAAABw", ChildResourceID: "AAAAAAAAAAAAAAAAAAAACA",
		CandidateDigest: sha256.Sum256(wire)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: r.Operation,
		Fields: []identity.FeatureField{
			{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: selected.OrganizationID}},
			{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: b.RecordID}},
			{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: selected.ConnectionVersion}},
			{Name: "mode", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}},
			{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "provider"}},
			{Name: "child-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(selected.ChildCommandID)}},
			{Name: "child-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(selected.ChildUserID)}},
			{Name: "child-resource", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: selected.ChildResourceID}},
			{Name: "candidate", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: selected.CandidateDigest[:]}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	digest := securityAuditScopeDigest(b, &r.Operation, "scim_connection", b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	p := CommandPlan{SCIMReconcileApply: selected, Feature: &r, SubjectType: "scim_connection",
		Contributors: []ContributorDescriptor{{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}, r.Contributor,
			{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}},
		Audits: []AuditPlan{{EventType: "identity.scim.connection-reconcile-apply.prepared", SchemaVersion: 1, BindingDigest: digest,
			RetentionPolicyVersion: 17, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
			Required: true, RetentionClass: "protected"}},
	}
	return b, command, p, wire
}

func TestSCIMManagedReconcileApplyPreparationRetainsExactOriginal(t *testing.T) {
	b, command, p, _ := scimApplyPreparationFixture(t)
	if !validSCIMManagedReconcileApplyCommand(command, p) {
		t.Fatal("original human-scoped selected child denied")
	}
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil {
		t.Fatal(err)
	}
	decoded.Digest = [32]byte{}
	if !reflect.DeepEqual(decoded, p) {
		t.Fatal("retention changed the original actor, scope or selected candidate")
	}
	for _, edit := range []func(*CommandPlan){
		func(p *CommandPlan) { p.SCIMReconcileApply.CandidateDigest[0] ^= 1 },
		func(p *CommandPlan) { p.SCIMReconcileApply.ChildCommandID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(p *CommandPlan) { p.SCIMReconcileApply.ChildUserID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(p *CommandPlan) { p.SCIMReconcileApply.ChildResourceID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(p *CommandPlan) { p.SCIMReconcileApply.OrganizationID = "AAAAAAAAAAAAAAAAAAAACQ" },
		func(p *CommandPlan) { p.SCIMReconcileApply.ConnectionVersion++ },
	} {
		_, original, changed, _ := scimApplyPreparationFixture(t)
		edit(&changed)
		if validSCIMManagedReconcileApplyCommand(original, changed) {
			t.Fatal("different candidate acquired the original opaque command")
		}
	}
}

func TestSCIMManagedReconcileApplyPreparationRejectsForeignEffects(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*identity.CommandBinding, *CommandPlan)
	}{
		{"missing selection", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileApply = nil }},
		{"zero connection version", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileApply.ConnectionVersion = 0 }},
		{"zero candidate", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileApply.CandidateDigest = [32]byte{} }},
		{"parent as child", func(b *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileApply.ChildCommandID = b.CommandID }},
		{"impersonated target", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "AAAAAAAAAAAAAAAAAAAABw" }},
		{"service actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount }},
		{"dry-run authority", func(b *identity.CommandBinding, p *CommandPlan) {
			r := SCIMManagedReconcileDryRunRegistration()
			p.Feature = &r
			b.OperationID, b.SchemaID = r.Operation.OperationID, r.Operation.SchemaID
		}},
		{"lifecycle", func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle = &LifecyclePlan{} }},
		{"identity mutation", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMUserUpdate = &SCIMUserUpdatePlan{} }},
		{"dry-run marker", func(_ *identity.CommandBinding, p *CommandPlan) { p.SCIMReconcileDryRunVersion = 7 }},
		{"child marker", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.SCIMManagedReconcileWithdrawal = &SCIMManagedReconcileWithdrawalPlan{}
		}},
		{"delivery", func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery = &DeliveryPlan{} }},
		{"extra contributor", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Contributors = append(p.Contributors, p.Contributors[0])
		}},
		{"foreign owner", func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Contributor.ContractID += ".foreign" }},
		{"foreign event", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].EventType += ".applied" }},
		{"optional audit", func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].Required = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _, p, _ := scimApplyPreparationFixture(t)
			tc.edit(&b, &p)
			if validSCIMManagedReconcileApplyPlan(b, p) {
				t.Fatal("foreign effect or actor acquired original preparation custody")
			}
		})
	}
}

func TestSCIMManagedReconcileApplyPreparationRejectsChangedCommandSelectors(t *testing.T) {
	for _, mode := range []string{"dry-run-mode", "unknown-mode", "other-connection", "other-version", "foreign-schema", "extra-field", "missing-field"} {
		t.Run(mode, func(t *testing.T) {
			_, command, p, _ := scimApplyPreparationFixture(t)
			spec, _ := command.Feature()
			switch mode {
			case "dry-run-mode", "unknown-mode":
				for i := range spec.Fields {
					if spec.Fields[i].Name == "mode" {
						spec.Fields[i].Value.Uint64 = 1
						if mode == "unknown-mode" {
							spec.Fields[i].Value.Uint64 = 3
						}
					}
				}
			case "other-connection":
				spec.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAACQ"
			case "other-version":
				for i := range spec.Fields {
					if spec.Fields[i].Name == "expected-version" {
						spec.Fields[i].Value.Uint64++
					}
				}
			case "foreign-schema":
				spec.Operation.SchemaID += ".foreign"
				spec.Binding.SchemaID = spec.Operation.SchemaID
			case "extra-field":
				spec.Fields = append(spec.Fields, identity.FeatureField{Name: "allow", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}})
			case "missing-field":
				spec.Fields = spec.Fields[1:]
			}
			changed, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal("negative selector must reach native validation", err)
			}
			if validSCIMManagedReconcileApplyCommand(changed, p) {
				t.Fatal("changed selector or dry-run acquired selected Apply custody")
			}
		})
	}
}

func TestSCIMManagedReconcileApplyPreparationStagesOnlyOriginalBytes(t *testing.T) {
	for _, mode := range []string{"original", "changed", "empty", "oversized", "foreign-owner", "returned", "wrong-phase", "repeat-stage", "changed-final", "repeat-final"} {
		t.Run(mode, func(t *testing.T) {
			b, command, p, wire := scimApplyPreparationFixture(t)
			owner := &scimApplyPreparationParticipant{marker: 1}
			frozen := &admittedKernelPlan{binding: b, feature: p.Feature, fingerprint: [32]byte{7}, scimReconcileApply: p.SCIMReconcileApply}
			w := Work{state: &workState{ctx: context.Background(), binding: b, generation: 3, feature: p.Feature,
				featureInvocation: owner, featureApplying: true, featureApplyCommand: &command, sqlStarted: true,
				execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 3}}}}}
			input, participant := wire, FeatureExecutionContributor(owner)
			switch mode {
			case "changed":
				input = []byte("another-candidate")
			case "empty":
				input = nil
			case "oversized":
				input = make([]byte, 32769)
			case "foreign-owner":
				participant = &scimApplyPreparationParticipant{marker: 2}
			case "returned":
				w.state.featureInvocation = nil
			case "wrong-phase":
				w.state.featureApplying = false
			}
			err := w.StageSCIMManagedReconcileApplyPreparation(participant, input)
			switch mode {
			case "original", "repeat-stage", "changed-final", "repeat-final":
				if err != nil {
					t.Fatal("original preparation bytes denied", err)
				}
			default:
				if err == nil || w.state.failed == nil {
					t.Fatal("invalid custody did not poison the Work")
				}
				return
			}
			if mode == "repeat-stage" {
				if w.StageSCIMManagedReconcileApplyPreparation(owner, wire) == nil || w.state.failed == nil {
					t.Fatal("staging twice remained committable")
				}
				return
			}
			w.state.featureApplying, w.state.featureCommitting = false, true
			w.state.featureApplyCommand, w.state.featureCommitCommand = nil, &command
			if mode == "changed-final" {
				input = []byte("reselected-after-staging")
			}
			err = w.ConfirmSCIMManagedReconcileApplyPreparation(owner, input)
			if mode == "changed-final" {
				if err == nil || w.state.failed == nil {
					t.Fatal("changed final bytes remained committable")
				}
			} else if err != nil || !w.state.scimReconcileApplyPreparation.confirmed {
				t.Fatal("unchanged original preparation cannot confirm", err)
			} else if mode == "repeat-final" && (w.ConfirmSCIMManagedReconcileApplyPreparation(owner, wire) == nil || w.state.failed == nil) {
				t.Fatal("ignored second confirmation remained committable")
			}
		})
	}
}

func TestSCIMManagedReconcileApplyRecoveryIdentityIsOriginalParticipantOnly(t *testing.T) {
	for _, mode := range []string{"original", "foreign-owner", "expired", "dry-run", "missing-plan", "zero-fingerprint"} {
		t.Run(mode, func(t *testing.T) {
			b, _, p, _ := scimApplyPreparationFixture(t)
			owner := &scimApplyPreparationParticipant{marker: 1}
			frozen := &admittedKernelPlan{binding: b, feature: p.Feature, fingerprint: [32]byte{7}, scimReconcileApply: p.SCIMReconcileApply}
			w := RecoveryWork{state: &recoveryWorkState{
				work:  Work{state: &workState{ctx: context.Background(), binding: b}},
				entry: registeredContributor{contributor: owner, descriptor: owner.Descriptor()}, plan: frozen, active: true,
			}}
			participant := FeatureExecutionContributor(owner)
			switch mode {
			case "foreign-owner":
				participant = &scimApplyPreparationParticipant{marker: 2}
			case "expired":
				w.state.active = false
			case "dry-run":
				r := SCIMManagedReconcileDryRunRegistration()
				frozen.feature = &r
			case "missing-plan":
				frozen.scimReconcileApply = nil
			case "zero-fingerprint":
				frozen.fingerprint = [32]byte{}
			}
			binding, fingerprint, err := w.SCIMManagedReconcileApplyCommandIdentity(participant)
			if mode == "original" {
				if err != nil || binding != b || fingerprint != ([32]byte{7}) {
					t.Fatal("original authenticated correlation lost", err)
				}
				binding.ActorID = "AAAAAAAAAAAAAAAAAAAACQ"
				fingerprint[0] ^= 1
				if frozen.binding != b || frozen.fingerprint != ([32]byte{7}) {
					t.Fatal("returned correlation changed retained original")
				}
			} else if err == nil || binding != (identity.CommandBinding{}) || fingerprint != ([32]byte{}) {
				t.Fatal("foreign or expired recovery read original preparation correlation")
			}
		})
	}
}

type scimApplyPreparationParticipant struct{ marker int }

func (*scimApplyPreparationParticipant) Descriptor() ContributorDescriptor {
	return SCIMManagedReconcileApplyRegistration().Contributor
}
func (*scimApplyPreparationParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SCIMManagedReconcileApplyRegistration().Operation}
}
func (*scimApplyPreparationParticipant) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}
func (*scimApplyPreparationParticipant) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	panic("preparation unit fixture must not execute a child")
}
func (*scimApplyPreparationParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}
func (*scimApplyPreparationParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	panic("preparation unit fixture must not manufacture recovery")
}
