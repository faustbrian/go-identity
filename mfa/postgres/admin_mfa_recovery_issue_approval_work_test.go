package mfapostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func recoveryIssueApprovalCaptureFixture(t *testing.T) (identity.CommandBinding, AdminMFARecoveryIssueApprovalCaptureIntent) {
	t.Helper()
	o := recoveryIssueApprovalOriginalFixture(t)
	s := o.intent.Spec()
	op := adminMFARecoveryIssueApprovalActorOperation()
	binding := identity.CommandBinding{CommandID: o.reference.ID(), TenantID: s.TenantID, UserID: s.UserID, ActorID: s.ApproverID, ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: o.policyID, PolicyVersion: o.policyVersion, RecordID: string(o.reference.ID()), CorrelationID: string(o.reference.ID())}
	capture := AdminMFARecoveryIssueApprovalCaptureIntent{Intent: o.intent,
		Approver:      identity.User{TenantID: s.TenantID, ID: identity.UserID(s.ApproverID), Status: identity.StatusActive, Version: o.approverUserVersion},
		Authorization: kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), SubjectID: authorization.SubjectID(s.ApproverID), PolicyNamespace: o.authorityNamespace}, Version: o.approverAuthorityVersion}, ValidUntil: o.validUntil}
	return binding, capture
}

func recoveryIssueApprovalCaptureCommandFixture(t *testing.T, binding identity.CommandBinding, capture AdminMFARecoveryIssueApprovalCaptureIntent) identity.Command {
	t.Helper()
	captureField, err := AdminMFARecoveryIssueApprovalCaptureField(binding, capture)
	if err != nil {
		t.Fatal(err)
	}
	actorField, err := AdminMFARecoveryIssueActorIntentField(capture.Intent)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: adminMFARecoveryIssueApprovalActorOperation(), Fields: []identity.FeatureField{actorField, captureField}})
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func recoveryIssueApprovalWorkRegistration(operation identity.FeatureOperation) kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: operation}
}

// These tests cover immutable structural and storage algorithms only, never
// genuine session capture, retained-key journal authentication or live Work.
func TestAdminMFARecoveryIssueApprovalCaptureBindsOriginalEpochsIntentAndDeadline(t *testing.T) {
	b, capture := recoveryIssueApprovalCaptureFixture(t)
	command := recoveryIssueApprovalCaptureCommandFixture(t, b, capture)
	reg := recoveryIssueApprovalWorkRegistration(adminMFARecoveryIssueApprovalActorOperation())
	life := kernel.LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}
	if err := adminMFARecoveryIssueApprovalCaptureScope(command, b, reg, life, capture); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*AdminMFARecoveryIssueApprovalCaptureIntent){
		"user epoch":          func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.Approver.Version++ },
		"authorization epoch": func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.Authorization.Version++ },
		"namespace":           func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.Authorization.Scope.PolicyNamespace = "other" },
		"cutoff extended":     func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.ValidUntil = c.ValidUntil.Add(time.Microsecond) },
		"cutoff shortened": func(c *AdminMFARecoveryIssueApprovalCaptureIntent) {
			c.ValidUntil = c.ValidUntil.Add(-time.Microsecond)
		},
		"intent changed": func(c *AdminMFARecoveryIssueApprovalCaptureIntent) {
			spec := c.Intent.Spec()
			spec.Reason = "different original reason"
			var err error
			c.Intent, err = mfa.NewAdminMFARecoveryIssueIntent(spec)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := capture
			mutate(&changed)
			if adminMFARecoveryIssueApprovalCaptureScope(command, b, reg, life, changed) == nil {
				t.Fatal("changed capture original selected")
			}
		})
	}
	for _, wrong := range []kernel.LifecyclePlan{
		{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1},
		{EventType: life.EventType, EventIndex: 1, AfterVersion: 1},
		{EventType: life.EventType, BeforeVersion: 1, AfterVersion: 2},
	} {
		if adminMFARecoveryIssueApprovalCaptureScope(command, b, reg, wrong, capture) == nil {
			t.Fatal("wrong capture lifecycle/profile selected")
		}
	}
	reg.Operation = adminMFAResetApprovalOperation()
	if adminMFARecoveryIssueApprovalCaptureScope(command, b, reg, life, capture) == nil {
		t.Fatal("reset approval profile selected")
	}
	spec, _ := command.Feature()
	encoded, err := json.Marshal(spec.Fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{capture.Intent.Spec().Reason, string(capture.Intent.Spec().IdentifierID)} {
		if strings.Contains(string(encoded), raw) {
			t.Fatal("raw reason/channel leaked into capture fields")
		}
	}
}

func TestAdminMFARecoveryIssueApprovalCaptureRejectsForeignMetadataAndLossyDeadline(t *testing.T) {
	b, capture := recoveryIssueApprovalCaptureFixture(t)
	for _, mutate := range []func(*AdminMFARecoveryIssueApprovalCaptureIntent){
		func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.Approver.Status = identity.StatusSuspended },
		func(c *AdminMFARecoveryIssueApprovalCaptureIntent) {
			c.Approver.ID = identity.UserID(c.Intent.Spec().AdministratorID)
		},
		func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.Approver.Version = 0 },
		func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.Authorization.Scope.SubjectID = "other" },
		func(c *AdminMFARecoveryIssueApprovalCaptureIntent) { c.ValidUntil = c.ValidUntil.Add(time.Nanosecond) },
	} {
		changed := capture
		mutate(&changed)
		if _, err := AdminMFARecoveryIssueApprovalCaptureField(b, changed); err == nil {
			t.Fatal("invalid claimed capture metadata accepted structurally")
		}
	}
	now := capture.ValidUntil.Add(-time.Microsecond)
	original, err := adminMFARecoveryIssueApprovalCaptureOriginal(b, capture, now)
	if err != nil || original.reference.ID() != b.CommandID || original.capturedAt != now || original.validUntil != capture.ValidUntil {
		t.Fatal("original cutoff/reference changed")
	}
	if _, err := adminMFARecoveryIssueApprovalCaptureOriginal(b, capture, capture.ValidUntil); err == nil {
		t.Fatal("exclusive capture deadline accepted")
	}
}

func TestAdminMFARecoveryIssueApprovalCaptureInsertIsNewOnlyAndTimeFollowsLock(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	f := newRecoveryIssueApprovalSQLFixture(t, o)
	store := f.store()
	if err := insertAdminMFARecoveryIssueApprovalCapture(t.Context(), store, o); err == nil {
		t.Fatal("duplicate retained row presented as new capture")
	}
	store.sql.exec = func(_ context.Context, sql string, _ ...any) (int64, error) {
		if sql != adminMFARecoveryIssueApprovalInsertSQL {
			return 0, errors.New("unexpected statement")
		}
		return 1, nil
	}
	if err := insertAdminMFARecoveryIssueApprovalCapture(t.Context(), store, o); err != nil {
		t.Fatal(err)
	}
	f.afterLock = func() { f.now = o.validUntil }
	if err := insertAdminMFARecoveryIssueApprovalCapture(t.Context(), store, o); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("cutoff checked before simulated lock wait")
	}
}

func recoveryIssueApprovalConsumptionFixture(t *testing.T) (identity.CommandBinding, kernel.FeatureRegistration, identity.Command, AdminMFARecoveryIssueApprovalObservation) {
	t.Helper()
	original := recoveryIssueApprovalOriginalFixture(t)
	binding := recoveryIssueApprovalCommandFixture(original)
	actorField, err := AdminMFARecoveryIssueActorIntentField(original.intent)
	if err != nil {
		t.Fatal(err)
	}
	field, err := AdminMFARecoveryIssueApprovalConsumptionField(binding, original.reference, original.intent)
	if err != nil {
		t.Fatal(err)
	}
	reg := recoveryIssueApprovalWorkRegistration(adminMFARecoveryIssueActorOperation())
	issue, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: reg.Operation, Fields: []identity.FeatureField{actorField, field}})
	if err != nil {
		t.Fatal(err)
	}
	capture, err := adminMFARecoveryIssueApprovalOriginalCaptureCommand(original)
	if err != nil {
		t.Fatal(err)
	}
	observation := AdminMFARecoveryIssueApprovalObservation{state: &adminMFARecoveryIssueApprovalObservationState{original: original, issue: issue, capture: capture, fingerprint: [32]byte{3}, generation: 1}}
	return binding, reg, issue, observation
}

func TestAdminMFARecoveryIssueApprovalObservationReconstructsOnlyExactOriginalCapture(t *testing.T) {
	b, reg, issue, o := recoveryIssueApprovalConsumptionFixture(t)
	if err := o.validate(issue, b, reg); err != nil {
		t.Fatal(err)
	}
	spec, ok := o.state.capture.Feature()
	if !ok || spec.Operation != adminMFARecoveryIssueApprovalActorOperation() || len(spec.Fields) != 2 || spec.Binding.ActorID != o.state.original.intent.Spec().ApproverID || spec.Binding.RecordID != string(o.state.original.reference.ID()) || spec.Binding.CorrelationID != spec.Binding.RecordID {
		t.Fatal("original capture scope changed")
	}
	capture := AdminMFARecoveryIssueApprovalCaptureIntent{Intent: o.state.original.intent, Approver: o.Approver(), Authorization: o.Authorization(), ValidUntil: o.ValidUntil()}
	field, err := AdminMFARecoveryIssueApprovalCaptureField(spec.Binding, capture)
	if err != nil || !adminMFARecoveryIssueApprovalHasExactField(spec.Fields, field) {
		t.Fatal("reconstructed original epochs/cutoff differ")
	}
	for name, mutate := range map[string]func(*adminMFARecoveryIssueApprovalObservationState){
		"user epoch":          func(s *adminMFARecoveryIssueApprovalObservationState) { s.original.approverUserVersion++ },
		"authorization epoch": func(s *adminMFARecoveryIssueApprovalObservationState) { s.original.approverAuthorityVersion++ },
		"namespace":           func(s *adminMFARecoveryIssueApprovalObservationState) { s.original.authorityNamespace = "other" },
		"policy":              func(s *adminMFARecoveryIssueApprovalObservationState) { s.original.policyVersion++ },
		"cutoff": func(s *adminMFARecoveryIssueApprovalObservationState) {
			s.original.validUntil = s.original.validUntil.Add(time.Second)
		},
		"capture": func(s *adminMFARecoveryIssueApprovalObservationState) { s.capture = identity.Command{} },
		"issue":   func(s *adminMFARecoveryIssueApprovalObservationState) { s.issue = identity.Command{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := *o.state
			mutate(&changed)
			if (AdminMFARecoveryIssueApprovalObservation{state: &changed}).validate(issue, b, reg) == nil {
				t.Fatal("changed observation supplied freshly substituted original")
			}
		})
	}
	issueSpec, _ := issue.Feature()
	reconstructed, err := identity.NewFeatureCommand(issueSpec)
	if err != nil {
		t.Fatal(err)
	}
	if o.validate(reconstructed, b, reg) == nil {
		t.Fatal("reconstructed issue replaced opaque original command")
	}
}

func TestAdminMFARecoveryIssueApprovalObserveMatchesAllStoredIntentBindingsWithoutProof(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	args, err := o.args()
	if err != nil {
		t.Fatal(err)
	}
	store := adminMFARecoveryIssueApprovalStore{sql: totpAttemptSQL{
		exec: func(context.Context, string, ...any) (int64, error) {
			t.Fatal("observation mutated storage")
			return 0, nil
		},
		query: func(_ context.Context, sql string, got []any, dest ...any) error {
			if sql != adminMFARecoveryIssueApprovalObserveSQL || !reflect.DeepEqual(got, args[:14]) {
				return pgx.ErrNoRows
			}
			*dest[0].(*string) = o.policyID
			*dest[1].(*string) = strconv.FormatUint(o.policyVersion, 10)
			*dest[2].(*string) = o.authorityNamespace
			*dest[3].(*string) = strconv.FormatUint(o.approverUserVersion, 10)
			*dest[4].(*string) = strconv.FormatUint(o.approverAuthorityVersion, 10)
			*dest[5].(*time.Time), *dest[6].(*time.Time) = o.capturedAt, o.validUntil
			return nil
		},
	}}
	observed, err := observeOriginalAdminMFARecoveryIssueApproval(t.Context(), store, o.reference, o.intent)
	if err != nil || !reflect.DeepEqual(observed, o) {
		t.Fatal("unlocked original projection changed")
	}
	spec := o.intent.Spec()
	spec.VerificationVersion++
	changed, err := mfa.NewAdminMFARecoveryIssueIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := observeOriginalAdminMFARecoveryIssueApproval(t.Context(), store, o.reference, changed); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("changed channel version matched original approval row")
	}
}

func TestAdminMFARecoveryIssueApprovalZeroWorkAndImplicitExportsDeny(t *testing.T) {
	b, capture := recoveryIssueApprovalCaptureFixture(t)
	captureCommand := recoveryIssueApprovalCaptureCommandFixture(t, b, capture)
	if _, err := StageAdminMFARecoveryIssueApprovalCapture(context.Background(), kernel.Work{}, nil, captureCommand, capture); err == nil {
		t.Fatal("zero Work captured approval")
	}
	_, _, issue, observation := recoveryIssueApprovalConsumptionFixture(t)
	o := observation.state.original
	if _, err := ObserveAdminMFARecoveryIssueApproval(context.Background(), kernel.Work{}, nil, issue, o.reference, o.intent); err == nil {
		t.Fatal("zero Work observed approval")
	}
	if err := StageAdminMFARecoveryIssueApprovalConsumption(context.Background(), kernel.Work{}, nil, issue, observation); err == nil {
		t.Fatal("zero Work reserved approval")
	}
	if err := observation.requireOriginalWork(kernel.Work{}, nil); err == nil {
		t.Fatal("observation granted detached Work custody")
	}
	for _, value := range []any{capture, observation} {
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("implicit custody export permitted")
		}
		for _, raw := range []string{capture.Intent.Spec().Reason, string(capture.Intent.Spec().IdentifierID)} {
			if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), raw) {
				t.Fatal("custody diagnostics leaked reason/channel")
			}
		}
	}
}
