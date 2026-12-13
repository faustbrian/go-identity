package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type firstPasswordGenericPhase struct{}

func (*firstPasswordGenericPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
}

func firstPasswordIntentFixture() FirstPasswordIntent {
	return FirstPasswordIntent{Credential: identity.CredentialRef{ID: "password-sensitive", TenantID: "tenant", UserID: "user", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1}, Authority: UserAuthorityAdmission{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13}}
}

func firstPasswordSpecFixture(t *testing.T, intent FirstPasswordIntent) identity.FeatureCommandSpec {
	t.Helper()
	s := featureCodecSpec()
	s.Operation = FirstPasswordRegistration().Operation
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.TenantID, s.Binding.UserID, s.Binding.RecordID = intent.Credential.TenantID, intent.Credential.UserID, string(intent.Credential.ID)
	s.Binding.ActorKind, s.Binding.ActorID = authorization.SubjectUser, identity.ActorID(s.Binding.UserID)
	var err error
	s.Fields, err = FirstPasswordFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func firstPasswordKernelCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	return firstPasswordCodecCommand(t, spec, firstPasswordCodecHash(t, false), "193847", 17)
}

type firstPasswordMappingPhase struct {
	*firstPasswordGenericPhase
	intent FirstPasswordIntent
}

func (p *firstPasswordMappingPhase) FirstPassword(identity.Command) (FirstPasswordIntent, error) {
	return p.intent, nil
}
func (*firstPasswordMappingPhase) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func TestFirstPasswordBindsFullWidthOriginalIntent(t *testing.T) {
	for _, epoch := range []uint64{1, 1<<53 + 1, 1 << 63, ^uint64(0)} {
		i := firstPasswordIntentFixture()
		i.Authority.CredentialAuthorityVersion = epoch
		s := firstPasswordSpecFixture(t, i)
		if got, err := decodeFirstPassword(s); err != nil || got != i {
			t.Fatal("original independent authority lost", err)
		}
		for _, mode := range []string{"tenant", "user", "target", "other-actor", "api-key", "schema", "operation", "record-policy", "version-policy", "anonymous-flow", "missing", "duplicate", "unknown", "extra-bool", "extra-time", "extra-bytes", "extra-int", "narrowed-kind", "wrong-kind"} {
			t.Run(mode, func(t *testing.T) {
				candidate := s
				candidate.Fields = append([]identity.FeatureField(nil), s.Fields...)
				switch mode {
				case "tenant":
					candidate.Binding.TenantID = "other"
				case "user":
					candidate.Binding.UserID = "other"
				case "target":
					candidate.Binding.RecordID = "other"
				case "other-actor":
					candidate.Binding.ActorID = "other"
				case "api-key":
					candidate.Binding.ActorKind = authorization.SubjectAPIKey
				case "schema":
					candidate.Operation.SchemaID += "-alias"
				case "operation":
					candidate.Operation.OperationID = "identity.password.change"
				case "record-policy":
					candidate.Operation.RecordRequirement = identity.FeatureRecordOmitted
				case "version-policy":
					candidate.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
				case "anonymous-flow":
					candidate.Binding.AnonymousFlowID = "flow"
				case "missing":
					candidate.Fields = candidate.Fields[:len(candidate.Fields)-1]
				case "duplicate":
					candidate.Fields = append(candidate.Fields, candidate.Fields[0])
				case "unknown":
					candidate.Fields = append(candidate.Fields, identity.FeatureField{Name: "first-password.unknown", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "unknown"}})
				case "extra-bool":
					candidate.Fields[0].Value.Bool = true
				case "extra-time":
					candidate.Fields[0].Value.Time = time.Unix(1, 0)
				case "extra-bytes":
					candidate.Fields[0].Value.Bytes = []byte{}
				case "extra-int":
					candidate.Fields[0].Value.Int64 = 1
				case "narrowed-kind":
					candidate.Fields[4].Value.Uint64 = 1<<32 + 1
				case "wrong-kind":
					candidate.Fields[0].Value.Kind = identity.FeatureBytes
				}
				if got, err := decodeFirstPassword(candidate); err == nil || got != (FirstPasswordIntent{}) {
					t.Fatal("foreign or noncanonical first-password intent admitted")
				}
			})
		}
	}
	if encoded, err := json.Marshal(firstPasswordIntentFixture()); err == nil || len(encoded) != 0 {
		t.Fatal("first-password authority serialized")
	}
	if strings.Contains(fmt.Sprintf("%#v", firstPasswordIntentFixture()), "password-sensitive") {
		t.Fatal("first-password authority disclosed")
	}
}

func TestFirstPasswordRequiresCompleteNativeMappingAndProtectedEffects(t *testing.T) {
	i := firstPasswordIntentFixture()
	s := firstPasswordSpecFixture(t, i)
	command := firstPasswordKernelCommand(t, s)
	native := &firstPasswordMappingPhase{firstPasswordGenericPhase: &firstPasswordGenericPhase{}, intent: i}
	r := FirstPasswordRegistration()
	plan := CommandPlan{Feature: &r, SubjectType: "credential", Lifecycle: &LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}, Audits: []AuditPlan{{RetentionClass: "protected"}}}
	if got, err := firstPasswordCommand(native, command, plan); err != nil || got != i {
		t.Fatal("exact native first-password mapping rejected", err)
	}
	for _, mode := range []string{"mapping", "subject", "lifecycle", "event-index", "version", "unprotected", "missing-audit", "replacement", "capability", "issuance", "delivery"} {
		t.Run(mode, func(t *testing.T) {
			candidate, owner := plan, *native
			feature, lifecycle := *plan.Feature, *plan.Lifecycle
			candidate.Feature, candidate.Lifecycle = &feature, &lifecycle
			candidate.Audits = append([]AuditPlan(nil), plan.Audits...)
			switch mode {
			case "mapping":
				owner.intent.Authority.CredentialAuthorityVersion++
			case "subject":
				candidate.SubjectType = "user"
			case "lifecycle":
				candidate.Lifecycle.EventType = "password.changed.v1"
			case "event-index":
				candidate.Lifecycle.EventIndex = 1
			case "version":
				candidate.Lifecycle.BeforeVersion, candidate.Lifecycle.AfterVersion = 1, 2
			case "unprotected":
				candidate.Audits[0].RetentionClass = "standard"
			case "missing-audit":
				candidate.Audits = nil
			case "replacement":
				candidate.Feature.Operation.OperationID = "identity.password.change"
			case "capability":
				candidate.Capability = &CapabilityPlan{}
			case "issuance":
				candidate.CapabilityIssuance = &CapabilityIssuancePlan{}
			case "delivery":
				candidate.Delivery = &DeliveryPlan{}
			}
			if got, err := firstPasswordCommand(&owner, command, candidate); err == nil || got != (FirstPasswordIntent{}) {
				t.Fatal("incomplete original first-password mapping/effects admitted")
			}
		})
	}
}

func TestFirstPasswordRejectsNonInitialReferenceAndMissingEpochs(t *testing.T) {
	for _, mode := range []string{"owner", "kind", "zero-version", "existing-version", "zero-user", "zero-identifier", "zero-credential"} {
		i := firstPasswordIntentFixture()
		switch mode {
		case "owner":
			i.Credential.Owner = "passkey"
		case "kind":
			i.Credential.Kind = identity.CredentialPasskey
		case "zero-version":
			i.Credential.Version = 0
		case "existing-version":
			i.Credential.Version = 2
		case "zero-user":
			i.Authority.UserAuthorityVersion = 0
		case "zero-identifier":
			i.Authority.IdentifierAuthorityVersion = 0
		case "zero-credential":
			i.Authority.CredentialAuthorityVersion = 0
		}
		if fields, err := FirstPasswordFields(i); err == nil || fields != nil {
			t.Fatal("noninitial reference or absent authority admitted", mode)
		}
	}
	if err := (Work{}).CreateFirstPasswordCredential(context.Background(), nil, identity.Command{}, firstPasswordIntentFixture()); err == nil {
		t.Fatal("zero Work created initial password")
	}
}

func TestFirstPasswordRejectsForeignWorkBeforeSQL(t *testing.T) {
	i := firstPasswordIntentFixture()
	s := firstPasswordSpecFixture(t, i)
	command := firstPasswordKernelCommand(t, s)
	owner := &firstPasswordMappingPhase{firstPasswordGenericPhase: &firstPasswordGenericPhase{}, intent: i}
	feature := FirstPasswordRegistration()
	lifecycle := LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}
	for _, mode := range []string{"unprepared", "already-created", "foreign-owner", "changed-intent", "reconstructed-command", "missing-original", "commit-phase", "returned", "nil-context"} {
		t.Run(mode, func(t *testing.T) {
			frozen := &admittedKernelPlan{binding: s.Binding, feature: &feature, lifecycle: &lifecycle, fingerprint: [32]byte{1}}
			work := Work{state: &workState{ctx: t.Context(), binding: s.Binding, generation: 1, feature: &feature, lifecycle: &workLifecycle{plan: lifecycle}, featureInvocation: owner, featureApplying: true, featureApplyCommand: &command, execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}, firstPassword: &firstPasswordProgress{owner: owner, command: command, intent: i}}}
			participant, candidate, intent, ctx := FeatureExecutionContributor(owner), command, i, t.Context()
			switch mode {
			case "unprepared":
				work.state.firstPassword = nil
			case "already-created":
				work.state.firstPassword.created = true
			case "foreign-owner":
				participant = &firstPasswordMappingPhase{firstPasswordGenericPhase: &firstPasswordGenericPhase{}, intent: i}
			case "changed-intent":
				intent.Credential.ID = "other"
			case "reconstructed-command":
				spec, metadata := command.PasswordFirstSetFeature()
				hash, code, bearer, custody := command.PasswordFirstSetCustody()
				if !metadata || !custody {
					t.Fatal("original first-password fixture lost joint custody")
				}
				var err error
				candidate, err = identity.NewFeaturePasswordFirstSetCommand(spec, hash, code, bearer)
				if err != nil {
					t.Fatal("reconstruct first-password custody", err)
				}
			case "missing-original":
				work.state.featureApplyCommand = nil
			case "commit-phase":
				work.state.featureApplying = false
				work.state.featureCommitting = true
			case "returned":
				work.state.featureInvocation = nil
			case "nil-context":
				ctx = nil
			}
			if err := work.CreateFirstPasswordCredential(ctx, participant, candidate, intent); err == nil || work.state.sqlStarted || work.state.failed == nil {
				t.Fatal("foreign or repeated first-password effect did not fail before SQL")
			}
		})
	}
}

func TestFirstPasswordRecoveryDoesNotInferHistory(t *testing.T) {
	r := &Repository{}
	feature := FirstPasswordRegistration()
	s := firstPasswordSpecFixture(t, firstPasswordIntentFixture())
	for _, mode := range []string{"first-password", "unrelated-feature"} {
		selected := feature
		if mode == "unrelated-feature" {
			selected.Operation.OperationID = "identity.password.fixture"
		}
		work := Work{state: &workState{ctx: t.Context(), binding: s.Binding}}
		recovery := RecoveryWork{state: &recoveryWorkState{work: work, active: true, plan: &admittedKernelPlan{binding: s.Binding, feature: &selected}, entry: registeredContributor{contributor: r}}}
		status, err := r.RecoverParticipant(t.Context(), recovery)
		want := RecoveryUnknown
		if mode == "unrelated-feature" {
			want = RecoveryNotCommitted
		}
		if err != nil || status != want || work.state.sqlStarted {
			t.Fatal("first-password history inferred from present state or old feature changed", err)
		}
	}
}
func (*firstPasswordGenericPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}
func (*firstPasswordGenericPhase) ValidateFeatureCommand(identity.Command, CommandPlan) error {
	return nil
}
func (*firstPasswordGenericPhase) ApplyFeature(context.Context, Work, identity.Command) (identity.FeatureReceipt, error) {
	return identity.FeatureReceipt{}, nil
}
func (*firstPasswordGenericPhase) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}

func TestFirstPasswordRequiresTypedNativeEffect(t *testing.T) {
	p := &firstPasswordGenericPhase{}
	s := featureCodecSpec()
	s.Operation = p.FeatureOperations()[0]
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	command := featureCodecCommand(t, s)
	plan := CommandPlan{Feature: &FeatureRegistration{Contributor: p.Descriptor(), Operation: s.Operation}, SubjectType: "credential", Lifecycle: &LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}}
	if err := validateFeatureCommand(p, command, plan); err == nil {
		t.Fatal("generic password participant admitted first-password success without its closed kernel effect")
	}
}
