package mfapostgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func resetApprovalCaptureFixture(t *testing.T) (identity.CommandBinding, AdminMFAResetApprovalCaptureIntent) {
	t.Helper()
	o := resetApprovalOriginalFixture(t)
	s := o.intent.Spec()
	binding := identity.CommandBinding{CommandID: o.reference.ID(), TenantID: s.TenantID, UserID: s.UserID, ActorID: s.ApproverID, ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.admin-reset-approval", SchemaID: "mfa-admin-reset-approval", SchemaVersion: 1, PolicyID: o.policyID, PolicyVersion: o.policyVersion, CorrelationID: "approval-correlation", RecordID: string(o.reference.ID())}
	capture := AdminMFAResetApprovalCaptureIntent{Intent: o.intent, Approver: identity.User{ID: identity.UserID(s.ApproverID), TenantID: s.TenantID, Status: identity.StatusActive, Version: o.approverUserVersion}, Authorization: kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), SubjectID: authorization.SubjectID(s.ApproverID), PolicyNamespace: o.authorityNamespace}, Version: o.approverAuthorityVersion}, ValidUntil: o.validUntil}
	return binding, capture
}

func resetApprovalCaptureCommand(t *testing.T, binding identity.CommandBinding, capture AdminMFAResetApprovalCaptureIntent) identity.Command {
	t.Helper()
	field, err := AdminMFAResetApprovalCaptureField(binding, capture)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: adminMFAResetApprovalCaptureOperation(), Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func resetApprovalCaptureRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFAResetApprovalCaptureOperation()}
}

func TestAdminMFAResetApprovalCaptureFreezesActorVersionAuthorityAndCutoff(t *testing.T) {
	binding, capture := resetApprovalCaptureFixture(t)
	command := resetApprovalCaptureCommand(t, binding, capture)
	feature := resetApprovalCaptureRegistration()
	life := kernel.LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}
	if err := adminMFAResetApprovalCaptureScope(command, binding, feature, life, capture); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*AdminMFAResetApprovalCaptureIntent){
		"user record changed": func(c *AdminMFAResetApprovalCaptureIntent) { c.Approver.Version++ },
		"epoch changed":       func(c *AdminMFAResetApprovalCaptureIntent) { c.Authorization.Version++ },
		"namespace changed":   func(c *AdminMFAResetApprovalCaptureIntent) { c.Authorization.Scope.PolicyNamespace = "other" },
		"cutoff extended":     func(c *AdminMFAResetApprovalCaptureIntent) { c.ValidUntil = c.ValidUntil.Add(time.Microsecond) },
		"cutoff shortened":    func(c *AdminMFAResetApprovalCaptureIntent) { c.ValidUntil = c.ValidUntil.Add(-time.Microsecond) },
		"reason changed": func(c *AdminMFAResetApprovalCaptureIntent) {
			s := c.Intent.Spec()
			s.Reason = "another recovery reason"
			var err error
			c.Intent, err = mfa.NewAdminMFAResetIntent(s)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := capture
			mutate(&changed)
			if err := adminMFAResetApprovalCaptureScope(command, binding, feature, life, changed); err == nil {
				t.Fatal("original command admitted changed capture")
			}
		})
	}
	otherZone := capture
	otherZone.ValidUntil = capture.ValidUntil.In(time.FixedZone("same instant", 3600))
	original, _ := AdminMFAResetApprovalCaptureField(binding, capture)
	translated, err := AdminMFAResetApprovalCaptureField(binding, otherZone)
	if err != nil || !bytes.Equal(original.Value.Bytes, translated.Value.Bytes) {
		t.Fatal("same instant changed frozen UTC cutoff")
	}
}

func TestAdminMFAResetApprovalCaptureRejectsForeignScope(t *testing.T) {
	binding, capture := resetApprovalCaptureFixture(t)
	command := resetApprovalCaptureCommand(t, binding, capture)
	feature := resetApprovalCaptureRegistration()
	life := kernel.LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"target":      func(b *identity.CommandBinding) { b.UserID = "other-target" },
		"tenant":      func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
		"actor":       func(b *identity.CommandBinding) { b.ActorID = "administrator" },
		"record":      func(b *identity.CommandBinding) { b.RecordID = "other-record" },
		"schema":      func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"policy":      func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"correlation": func(b *identity.CommandBinding) { b.CorrelationID = "other-correlation" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			mutate(&changed)
			if adminMFAResetApprovalCaptureScope(command, changed, feature, life, capture) == nil {
				t.Fatal("foreign binding accepted")
			}
		})
	}
	feature.Contributor.Version++
	if adminMFAResetApprovalCaptureScope(command, binding, feature, life, capture) == nil {
		t.Fatal("foreign contributor contract accepted")
	}
	feature = resetApprovalCaptureRegistration()
	life.BeforeVersion, life.AfterVersion = 1, 2
	if adminMFAResetApprovalCaptureScope(command, binding, feature, life, capture) == nil {
		t.Fatal("update lifecycle accepted as creation")
	}
}

func TestAdminMFAResetApprovalCaptureRejectsInactiveAndLossyInput(t *testing.T) {
	binding, capture := resetApprovalCaptureFixture(t)
	for name, mutate := range map[string]func(*AdminMFAResetApprovalCaptureIntent){
		"inactive approver":     func(c *AdminMFAResetApprovalCaptureIntent) { c.Approver.Status = identity.StatusSuspended },
		"foreign approver":      func(c *AdminMFAResetApprovalCaptureIntent) { c.Approver.ID = "other" },
		"zero version":          func(c *AdminMFAResetApprovalCaptureIntent) { c.Approver.Version = 0 },
		"foreign epoch subject": func(c *AdminMFAResetApprovalCaptureIntent) { c.Authorization.Scope.SubjectID = "other" },
		"zero epoch":            func(c *AdminMFAResetApprovalCaptureIntent) { c.Authorization.Version = 0 },
		"zero cutoff":           func(c *AdminMFAResetApprovalCaptureIntent) { c.ValidUntil = time.Time{} },
		"lossy cutoff":          func(c *AdminMFAResetApprovalCaptureIntent) { c.ValidUntil = c.ValidUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := capture
			mutate(&changed)
			if _, err := AdminMFAResetApprovalCaptureField(binding, changed); err == nil {
				t.Fatal("invalid capture accepted")
			}
		})
	}
}

func TestAdminMFAResetApprovalCapturePreservesOriginalExclusiveDeadline(t *testing.T) {
	binding, capture := resetApprovalCaptureFixture(t)
	now := capture.ValidUntil.Add(-time.Microsecond)
	original, err := adminMFAResetApprovalCaptureOriginal(binding, capture, now)
	if err != nil || !original.validUntil.Equal(capture.ValidUntil) || !original.capturedAt.Equal(now) || original.reference.ID() != binding.CommandID || original.approverUserVersion != capture.Approver.Version || original.approverAuthorityVersion != capture.Authorization.Version {
		t.Fatalf("original capture changed: %v", err)
	}
	for _, now := range []time.Time{capture.ValidUntil, capture.ValidUntil.Add(time.Microsecond), {}} {
		if _, err := adminMFAResetApprovalCaptureOriginal(binding, capture, now); err == nil {
			t.Fatal("missing or expired database time accepted")
		}
	}
}

func TestAdminMFAResetApprovalCaptureStagesExactlyOneNativeCreation(t *testing.T) {
	binding, capture := resetApprovalCaptureFixture(t)
	original, err := adminMFAResetApprovalCaptureOriginal(binding, capture, capture.ValidUntil.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, affected := range []int64{0, 1, 2} {
		queries := 0
		store := adminMFAResetApprovalStore{sql: totpAttemptSQL{
			exec: func(_ context.Context, query string, args ...any) (int64, error) {
				if query != adminMFAResetApprovalInsertSQL || len(args) != 16 || !args[15].(time.Time).Equal(capture.ValidUntil) {
					t.Fatal("capture did not use original native insert and cutoff")
				}
				return affected, nil
			},
			query: func(_ context.Context, query string, _ []any, dest ...any) error {
				queries++
				if query != adminMFAResetApprovalLockSQL {
					t.Fatal("capture did not validate original native row")
				}
				*dest[0].(*[]byte) = nil
				return nil
			},
		}}
		err := insertAdminMFAResetApprovalCapture(context.Background(), store, original)
		if affected == 1 {
			if err != nil || queries != 1 {
				t.Fatalf("native creation failed: %v", err)
			}
		} else {
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || conflict.CommandID != binding.CommandID || queries != 0 {
				t.Fatal("duplicate or invalid insert became a new creation")
			}
		}
	}
}

func TestAdminMFAResetApprovalCaptureRejectsAbsentWorkAndCancelledContext(t *testing.T) {
	binding, capture := resetApprovalCaptureFixture(t)
	command := resetApprovalCaptureCommand(t, binding, capture)
	if receipt, err := StageAdminMFAResetApprovalCapture(context.Background(), kernel.Work{}, nil, command, capture); err == nil || receipt != (identity.FeatureReceipt{}) {
		t.Fatal("absent Work staged approval")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if receipt, err := StageAdminMFAResetApprovalCapture(ctx, kernel.Work{}, nil, command, capture); !errors.Is(err, context.Canceled) || receipt != (identity.FeatureReceipt{}) {
		t.Fatal("cancelled call staged approval")
	}
}
