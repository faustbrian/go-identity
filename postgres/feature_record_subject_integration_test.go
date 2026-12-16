//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// These tests exercise the coordinator's closed representations and scoped
// admission/recovery. They do not prove a native SSO mutation or database commit.
func recordSubjectCodecSpec() identity.FeatureCommandSpec {
	s := featureCodecSpec()
	s.Operation = identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.directory-sync.finish-source-pass",
		SchemaID: "sso-directory-sync-source-pass-finish-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectRecord,
	}
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.SchemaVersion = s.Operation.OperationID, s.Operation.SchemaID, s.Operation.SchemaVersion
	s.Binding.UserID, s.Binding.AnonymousFlowID = "", ""
	s.Binding.ActorID, s.Binding.ActorKind = "directory-sync-service", authorization.SubjectServiceAccount
	s.Binding.RecordID = "source-pass-generation"
	return s
}

func recordSubjectPlanFixture(t *testing.T, operation identity.FeatureOperation) (*Coordinator, CommandPlan) {
	t.Helper()
	c, _, plan := featurePlanFixture(t)
	previous := plan.Feature.Contributor
	owner := ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-source-pass-finish", Version: 1}
	plan.Feature = &FeatureRegistration{Contributor: owner, Operation: operation}
	plan.SubjectType = "directory_sync_generation"
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = operation.OperationID, "standard"
	plan.Lifecycle.EventType, plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion = "directory_sync.source_pass_finished.v1", 1, 2
	for i, contributor := range plan.Contributors {
		if contributor == previous {
			plan.Contributors[i] = owner
		}
	}
	return c, plan
}

func TestFeatureRecordSubjectFingerprintAndJournalConserveExactScope(t *testing.T) {
	s := recordSubjectCodecSpec()
	claim, err := prepareClaim(featureCodecCommand(t, s), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	binding, operation, err := decodeObservedScope(claim.safeFields)
	if err != nil || binding != s.Binding || operation == nil || *operation != s.Operation {
		t.Fatal("record subject lost its exact safe scope", err)
	}
	receipt := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "generation-audit", Feature: &identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}}
	wire, err := encodeJournalResult(claim, receipt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeJournalResult(claim, wire)
	if err != nil || got.Binding != s.Binding || got.Feature == nil || *got.Feature != *receipt.Feature || got.User != (identity.User{}) || got.GlobalAuthorityAdvance != nil {
		t.Fatal("record receipt gained a user or deployment target", err)
	}
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"tenant":     func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other-tenant" },
		"generation": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other-generation" },
		"actor":      func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other-service" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := recordSubjectCodecSpec()
			mutate(&changed)
			other, err := prepareClaim(featureCodecCommand(t, changed), [32]byte{1})
			if err != nil || bytes.Equal(claim.canonical, other.canonical) || bytes.Equal(claim.safeFields, other.safeFields) {
				t.Fatal("changed record scope retained original fingerprint", err)
			}
			if _, err := decodeJournalResult(other, wire); err == nil {
				t.Fatal("foreign record scope replayed original receipt")
			}
		})
	}
	_, plan := recordSubjectPlanFixture(t, s.Operation)
	wire, err = encodeFeaturePlan(s.Binding, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	historical, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || historical.Feature == nil || historical.Feature.Operation != s.Operation {
		t.Fatal("historical plan lost explicit record subject", err)
	}
	if *plan.Feature != SSODirectorySyncSourcePassFinishRegistration() {
		t.Fatal("public registration changed native contributor")
	}
	for _, invalid := range []struct {
		subjectType string
		eventType   string
		contractID  string
	}{
		{"user", plan.Lifecycle.EventType, plan.Feature.Contributor.ContractID},
		{plan.SubjectType, "directory_sync.unrelated.v1", plan.Feature.Contributor.ContractID},
		{plan.SubjectType, plan.Lifecycle.EventType, "sso.other"},
	} {
		_, other := recordSubjectPlanFixture(t, s.Operation)
		other.SubjectType, other.Lifecycle.EventType = invalid.subjectType, invalid.eventType
		for i, contributor := range other.Contributors {
			if contributor == other.Feature.Contributor {
				other.Contributors[i].ContractID = invalid.contractID
			}
		}
		other.Feature.Contributor.ContractID = invalid.contractID
		if _, err := encodeFeaturePlan(s.Binding, [32]byte{1}, other); err == nil {
			t.Fatal("finish accepted another subject, lifecycle or contributor")
		}
	}
}

func TestFeatureRecordSubjectLifecycleDoesNotPopulateUserID(t *testing.T) {
	w, _, ap := auditFixture(t)
	s := recordSubjectCodecSpec()
	w.state.binding, w.state.subjectType = s.Binding, "directory_sync_generation"
	registration := SSODirectorySyncSourcePassFinishRegistration()
	w.state.feature = &registration
	plan := LifecyclePlan{EventType: "directory_sync.source_pass_finished.v1", BeforeVersion: 1, AfterVersion: 2}
	if err := bindLifecyclePlan(w, &plan); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := securityMutationAudit(w.state.ctx, s.Binding, 1, 2, now, "committed", s.Binding.OperationID, w.state.subjectType, s.Binding.RecordID, "standard", true)
	if err != nil {
		t.Fatal(err)
	}
	ap.EventType, ap.RetentionClass = s.Binding.OperationID, "standard"
	ap.BindingDigest, err = FeatureAuditBindingDigest(s.Binding, s.Operation, w.state.subjectType, record)
	if err != nil {
		t.Fatal(err)
	}
	if err := bindAuditPlans(w, []AuditPlan{ap}); err != nil {
		t.Fatal(err)
	}
	if err := w.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	if err := w.StageLifecycle(0, now); err != nil {
		t.Fatal(err)
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		t.Fatal("generation lifecycle missing", err)
	}
	event := events[0]
	if event.TenantID != s.Binding.TenantID || event.UserID != "" || event.SubjectType != "directory_sync_generation" || event.SubjectID != s.Binding.RecordID || event.OperationID != s.Binding.OperationID || event.BeforeVersion != 1 || event.AfterVersion != 2 {
		t.Fatal("generation lifecycle changed tenant, subject or transition")
	}
}

type recordSubjectCommitParticipant struct{ scopeFeatureParticipant }

func (*recordSubjectCommitParticipant) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return nil
}

func TestFeatureRecordSubjectRequiresNativeCommitFence(t *testing.T) {
	s := recordSubjectCodecSpec()
	_, plan := recordSubjectPlanFixture(t, s.Operation)
	command := featureCodecCommand(t, s)
	if err := validateFeatureCommand(&scopeFeatureParticipant{}, command, plan); err == nil {
		t.Fatal("finish without an original authority recheck reached Work")
	}
	if err := validateFeatureCommand(&recordSubjectCommitParticipant{}, command, plan); err != nil {
		t.Fatal("finish with the native commit recheck was rejected", err)
	}
}

func TestFeatureRecordSubjectAuditTargetsGenerationAndRetainsServiceActor(t *testing.T) {
	s := recordSubjectCodecSpec()
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := securityMutationAudit(context.Background(), s.Binding, 1, 2, now, "committed", s.Binding.OperationID, "directory_sync_generation", s.Binding.RecordID, "standard", true)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FeatureAuditBindingDigest(s.Binding, s.Operation, "directory_sync_generation", record)
	if err != nil {
		t.Fatal("generation audit was validated as an empty user", err)
	}
	plan := &admittedKernelPlan{
		binding: s.Binding, feature: &FeatureRegistration{Operation: s.Operation}, subjectType: "directory_sync_generation",
		audits:    []AuditPlan{{EventType: s.Binding.OperationID, EventIndex: 0, BindingDigest: digest, RetentionClass: "standard"}},
		lifecycle: &LifecyclePlan{EventType: "directory_sync.source_pass_finished.v1", BeforeVersion: 1, AfterVersion: 2},
	}
	mutations, err := featureMutationAudits(context.Background(), plan, now, "committed")
	if err != nil || len(mutations) != 1 {
		t.Fatal("generation mutation audit missing", err)
	}
	got := mutations[0]
	if got.Subject().Type() != "directory_sync_generation" || got.Subject().ID() != s.Binding.RecordID || got.Actor().Kind() != audit.ActorService || got.Actor().ID() != string(s.Binding.ActorID) || got.Context().TenantID() != string(s.Binding.TenantID) {
		t.Fatal("generation mutation audit substituted user, actor or tenant")
	}
}

func TestFeatureRecordSubjectWorkStillRequiresExactActiveParticipant(t *testing.T) {
	s := recordSubjectCodecSpec()
	native := &scopeFeatureParticipant{operations: []identity.FeatureOperation{s.Operation}}
	alias := &scopeFeatureParticipant{operations: []identity.FeatureOperation{s.Operation}}
	registration := &FeatureRegistration{Contributor: native.Descriptor(), Operation: s.Operation}
	transition := LifecyclePlan{EventType: "directory_sync.source_pass_finished.v1", BeforeVersion: 1, AfterVersion: 2}
	w := Work{state: &workState{ctx: context.Background(), binding: s.Binding, feature: registration, lifecycle: &workLifecycle{plan: transition}}}
	if _, _, _, err := w.FeatureScope(native); err == nil {
		t.Fatal("record subject bypassed invocation guard")
	}
	w.state.featureInvocation = native
	binding, selected, lifecycle, err := w.FeatureScope(native)
	if err != nil || binding != s.Binding || selected != *registration || lifecycle != transition {
		t.Fatal("record subject lost exact active scope", err)
	}
	if _, _, _, err := w.FeatureScope(alias); err == nil {
		t.Fatal("descriptor alias acquired record invocation")
	}
	recovery := RecoveryWork{state: &recoveryWorkState{work: w, entry: registeredContributor{contributor: native, descriptor: native.Descriptor()}, plan: &admittedKernelPlan{binding: s.Binding, feature: registration, lifecycle: &transition}, active: true}}
	if binding, _, _, err := recovery.FeatureScope(native); err != nil || binding != s.Binding {
		t.Fatal("record recovery lost its exact scope", err)
	}
	if _, _, _, err := recovery.FeatureScope(alias); err == nil {
		t.Fatal("descriptor alias acquired record recovery")
	}
	recovery.state.active = false
	if _, _, _, err := recovery.FeatureScope(native); err == nil {
		t.Fatal("expired record recovery retained authority")
	}
}

func TestFeatureRecordSubjectAdmissionAndRecoveryRequireGenerationResource(t *testing.T) {
	s := recordSubjectCodecSpec()
	c, plan := recordSubjectPlanFixture(t, s.Operation)
	claim, err := prepareClaim(featureCodecCommand(t, s), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	planWire, err := encodeFeaturePlan(s.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	receipt := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "generation-audit", Feature: &identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}}
	resultWire, err := encodeJournalResult(claim, receipt)
	if err != nil {
		t.Fatal(err)
	}
	state, class, version := "committed", "committed", int32(1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	stored := commandObservation{tenant: string(s.Binding.TenantID), purpose: s.Binding.OperationID, scope: claim.safeFields, fingerprint: bytes.Clone(fingerprint[:]), plan: planWire, state: &state, until: &now, now: now, result: resultWire, resultVersion: &version, class: &class}
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	c.admissionPolicy, c.queryPolicy = policy, policy
	q, caller := queryInputs(s.Binding)
	caller.Request.Resource = authorization.Resource{Type: "sso.directory-sync-generation", ID: authorization.ResourceID(s.Binding.RecordID)}
	c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) {
		return commandObservation{}, pgx.ErrNoRows
	}
	if got, err := c.ObserveCommandAdmission(context.Background(), q, caller); err != nil || !got.Absent {
		t.Fatal("explicit generation admission rejected", err)
	}
	c.registry = nil // Immutable committed history does not require today's registry.
	c.commandRead = func(context.Context, identity.CommandID) (commandObservation, error) { return stored, nil }
	got, err := c.RecoverFeatureCommand(context.Background(), q, caller)
	if err != nil || got.Binding != s.Binding || got.Feature == nil || *got.Feature != *receipt.Feature || got.User != (identity.User{}) {
		t.Fatal("generation-scoped recovery lost original receipt", err)
	}
	for name, mutate := range map[string]func(*authorization.DecisionContext){
		"user resource":       func(d *authorization.DecisionContext) { d.Request.Resource.Type = "identity.user" },
		"flow resource":       func(d *authorization.DecisionContext) { d.Request.Resource.Type = "identity.anonymous-flow" },
		"deployment resource": func(d *authorization.DecisionContext) { d.Request.Resource.Type = "identity.deployment-authority" },
		"other generation":    func(d *authorization.DecisionContext) { d.Request.Resource.ID = "other-generation" },
		"other actor":         func(d *authorization.DecisionContext) { d.Request.Subject.ID = "other-service" },
		"other tenant":        func(d *authorization.DecisionContext) { d.Request.Tenant = "other-tenant" },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := caller.Clone()
			mutate(&wrong)
			var forbidden identity.ForbiddenError
			if result, err := c.RecoverFeatureCommand(context.Background(), q, wrong); !errors.As(err, &forbidden) || result.Feature != nil || result.Binding.CommandID != "" {
				t.Fatal("broad policy grant admitted substituted generation recovery", err)
			}
			if result, err := c.ObserveCommandAdmission(context.Background(), q, wrong); !errors.As(err, &forbidden) || result != (CommandAdmission{}) {
				t.Fatal("broad policy grant admitted substituted generation admission", err)
			}
		})
	}
}
