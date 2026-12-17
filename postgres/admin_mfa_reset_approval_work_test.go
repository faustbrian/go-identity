package postgres

import (
	"context"
	"crypto/sha256"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

func resetApprovalWorkFixture(t *testing.T) (identity.CommandBinding, FeatureRegistration, LifecyclePlan, identity.Command, adminMFAResetApprovalWorkOriginal) {
	t.Helper()
	op := adminMFAResetApprovalWorkOperation()
	b := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "administrator", ActorKind: authorization.SubjectUser,
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "target", PolicyID: "recovery-policy", PolicyVersion: 3,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "reset-1"}
	actor := func(id identity.UserID, version uint64) adminMFAResetActorEpoch {
		return adminMFAResetActorEpoch{user: identity.User{TenantID: "tenant", ID: id, Status: identity.StatusActive, Version: version},
			authorization: UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: "tenant", SubjectID: authorization.SubjectID(id), PolicyNamespace: "identity"}, Version: version + 1}}
	}
	captured := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	o := adminMFAResetApprovalWorkOriginal{
		intent: adminMFAResetApprovedIntent{tenant: "tenant", target: "target", administrator: "administrator", approver: "approver",
			factorTarget: 1, factorID: "AAAAAAAAAAAAAAAAAAAABA", authorityVersion: 7, reason: "verified recovery request"},
		approvalReference: "AAAAAAAAAAAAAAAAAAAABQ", target: identity.User{TenantID: "tenant", ID: "target", Status: identity.StatusActive, Version: 9},
		administrator: actor("administrator", 2), approver: actor("approver", 4), capturedAt: captured, validUntil: captured.Add(time.Minute),
	}
	field, err := adminMFAResetApprovalWorkField(b, o)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	r := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	return b, r, LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}, command, o
}

func TestAdminMFAResetApprovalWorkIntentUsesStorageCanonicalWire(t *testing.T) {
	_, _, _, _, o := resetApprovalWorkFixture(t)
	wire := `{"Version":1,"Operation":"identity.admin.mfa-reset","Tenant":"tenant","TargetUser":"target","Administrator":"administrator","Approver":"approver","Target":1,"Factor":"AAAAAAAAAAAAAAAAAAAABA","AuthorityVersion":7,"Reason":"verified recovery request"}`
	want := sha256.Sum256([]byte(wire))
	got, err := o.intent.digest()
	if err != nil || got != want {
		t.Fatal("kernel and retained-storage intent wire disagree", err)
	}
}

func TestAdminMFAResetApprovalWorkBindsCompleteOriginalProjection(t *testing.T) {
	b, r, life, command, original := resetApprovalWorkFixture(t)
	if !adminMFAResetApprovalWorkMatches(b, r, life, command, original) {
		t.Fatal("exact original projection denied")
	}
	for name, mutate := range map[string]func(*adminMFAResetApprovalWorkOriginal){
		"tenant":        func(o *adminMFAResetApprovalWorkOriginal) { o.intent.tenant = "other" },
		"target":        func(o *adminMFAResetApprovalWorkOriginal) { o.intent.target = "other" },
		"administrator": func(o *adminMFAResetApprovalWorkOriginal) { o.intent.administrator = "other" },
		"approver": func(o *adminMFAResetApprovalWorkOriginal) {
			o.intent.approver = "other"
			o.approver.user.ID = "other"
			o.approver.authorization.Scope.SubjectID = "other"
		},
		"factor":                    func(o *adminMFAResetApprovalWorkOriginal) { o.intent.factorID = "AAAAAAAAAAAAAAAAAAAABg" },
		"all factor scope":          func(o *adminMFAResetApprovalWorkOriginal) { o.intent.factorTarget = 2; o.intent.factorID = "" },
		"authority":                 func(o *adminMFAResetApprovalWorkOriginal) { o.intent.authorityVersion++ },
		"reason":                    func(o *adminMFAResetApprovalWorkOriginal) { o.intent.reason = "different reason" },
		"approval reference":        func(o *adminMFAResetApprovalWorkOriginal) { o.approvalReference = "AAAAAAAAAAAAAAAAAAAAAg" },
		"target row version":        func(o *adminMFAResetApprovalWorkOriginal) { o.target.Version++ },
		"administrator row version": func(o *adminMFAResetApprovalWorkOriginal) { o.administrator.user.Version++ },
		"approver row version":      func(o *adminMFAResetApprovalWorkOriginal) { o.approver.user.Version++ },
		"administrator authority":   func(o *adminMFAResetApprovalWorkOriginal) { o.administrator.authorization.Version++ },
		"approver authority":        func(o *adminMFAResetApprovalWorkOriginal) { o.approver.authorization.Version++ },
		"administrator namespace": func(o *adminMFAResetApprovalWorkOriginal) {
			o.administrator.authorization.Scope.PolicyNamespace = "other"
		},
		"approver namespace": func(o *adminMFAResetApprovalWorkOriginal) { o.approver.authorization.Scope.PolicyNamespace = "other" },
		"capture":            func(o *adminMFAResetApprovalWorkOriginal) { o.capturedAt = o.capturedAt.Add(time.Microsecond) },
		"cutoff":             func(o *adminMFAResetApprovalWorkOriginal) { o.validUntil = o.validUntil.Add(time.Microsecond) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			mutate(&changed)
			if adminMFAResetApprovalWorkMatches(b, r, life, command, changed) {
				t.Fatal("changed original projection matched")
			}
		})
	}
}

func TestAdminMFAResetApprovalWorkRejectsInvalidAndCrossOperationInput(t *testing.T) {
	b, r, life, command, original := resetApprovalWorkFixture(t)
	for name, mutate := range map[string]func(*adminMFAResetApprovalWorkOriginal){
		"self approval":                   func(o *adminMFAResetApprovalWorkOriginal) { o.intent.approver = o.intent.administrator },
		"target approval":                 func(o *adminMFAResetApprovalWorkOriginal) { o.intent.approver = identity.ActorID(o.intent.target) },
		"implicit all":                    func(o *adminMFAResetApprovalWorkOriginal) { o.intent.factorID = "" },
		"all with factor":                 func(o *adminMFAResetApprovalWorkOriginal) { o.intent.factorTarget = 2 },
		"zero authority":                  func(o *adminMFAResetApprovalWorkOriginal) { o.intent.authorityVersion = 0 },
		"overflow authority":              func(o *adminMFAResetApprovalWorkOriginal) { o.intent.authorityVersion = math.MaxUint64 },
		"empty reason":                    func(o *adminMFAResetApprovalWorkOriginal) { o.intent.reason = " " },
		"control reason":                  func(o *adminMFAResetApprovalWorkOriginal) { o.intent.reason = "reason\n" },
		"missing reference":               func(o *adminMFAResetApprovalWorkOriginal) { o.approvalReference = "" },
		"reference is reset":              func(o *adminMFAResetApprovalWorkOriginal) { o.approvalReference = b.CommandID },
		"inactive target":                 func(o *adminMFAResetApprovalWorkOriginal) { o.target.Status = identity.StatusDeleted },
		"missing administrator authority": func(o *adminMFAResetApprovalWorkOriginal) { o.administrator.authorization.Version = 0 },
		"foreign approver authority":      func(o *adminMFAResetApprovalWorkOriginal) { o.approver.authorization.Scope.TenantID = "other" },
		"renewed imprecise cutoff":        func(o *adminMFAResetApprovalWorkOriginal) { o.validUntil = o.validUntil.Add(time.Nanosecond) },
		"empty validity":                  func(o *adminMFAResetApprovalWorkOriginal) { o.validUntil = o.capturedAt },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			mutate(&changed)
			if _, err := adminMFAResetApprovalWorkField(b, changed); err == nil {
				t.Fatal("invalid original bound")
			}
		})
	}
	for _, operation := range []string{"identity.mfa.disable", "identity.impersonation.start", "identity.admin.mfa-recovery-issue"} {
		changed := b
		changed.OperationID = operation
		if adminMFAResetApprovalWorkMatches(changed, r, life, command, original) {
			t.Fatal("foreign operation admitted")
		}
	}
	changedRegistration := r
	changedRegistration.Contributor.Owner = "identity/impersonation/postgres"
	if adminMFAResetApprovalWorkMatches(b, changedRegistration, life, command, original) {
		t.Fatal("foreign contributor admitted")
	}
	changedLife := life
	changedLife.EventType = "factor.disabled.v1"
	if adminMFAResetApprovalWorkMatches(b, r, changedLife, command, original) {
		t.Fatal("foreign lifecycle admitted")
	}
	changedLife = life
	changedLife.BeforeVersion--
	changedLife.AfterVersion--
	if adminMFAResetApprovalWorkMatches(b, r, changedLife, command, original) {
		t.Fatal("other aggregate generation admitted")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"schema":         func(b *identity.CommandBinding) { b.SchemaID = "other" },
		"schema version": func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"non-human":      func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"record":         func(b *identity.CommandBinding) { b.RecordID = "other" },
		"actor":          func(b *identity.CommandBinding) { b.ActorID = "other" },
		"policy":         func(b *identity.CommandBinding) { b.PolicyVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			mutate(&changed)
			if adminMFAResetApprovalWorkMatches(changed, r, life, command, original) {
				t.Fatal("foreign binding admitted")
			}
		})
	}
}

func TestAdminMFAResetApprovalWorkAllowsExplicitAllScopeAndFullWidthGeneration(t *testing.T) {
	b, r, _, _, original := resetApprovalWorkFixture(t)
	original.intent.factorTarget, original.intent.factorID = 2, ""
	original.intent.authorityVersion = math.MaxUint64 - 1
	field, err := adminMFAResetApprovalWorkField(b, original)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: r.Operation, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	life := LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: math.MaxUint64 - 1, AfterVersion: math.MaxUint64}
	if !adminMFAResetApprovalWorkMatches(b, r, life, command, original) {
		t.Fatal("explicit all scope or unsigned generation was lost")
	}
}

// Test contributor supplies no authentication, storage or reset implementation.
// These tests prove only early Work/custody rejection, not an accepted reset.
type resetApprovalWorkParticipant struct{ scopeFeatureParticipant }

func (*resetApprovalWorkParticipant) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func TestAdminMFAResetApprovalWorkPreservesOpaqueCommandAndPoisonsRejection(t *testing.T) {
	for _, mode := range []string{"reconstructed", "wrong-original-intent", "returned", "admission", "foreign-owner", "nil-context", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			b, r, life, command, original := resetApprovalWorkFixture(t)
			owner := &resetApprovalWorkParticipant{}
			w := Work{state: &workState{ctx: t.Context(), binding: b, feature: &r, lifecycle: &workLifecycle{plan: life},
				featureInvocation: owner, featureCommitting: true, featureCommitCommand: &command}}
			candidate, participant, ctx := command, FeatureExecutionContributor(owner), context.Context(t.Context())
			switch mode {
			case "reconstructed":
				spec, _ := command.Feature()
				var err error
				candidate, err = identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "wrong-original-intent":
				original.intent.reason = "not originally approved"
			case "returned":
				w.state.featureInvocation = nil
			case "admission":
				w.state.featureCommitting = false
			case "foreign-owner":
				participant = &resetApprovalWorkParticipant{}
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			//glippy:ignore nil-flow -- the nil-context case proves a nil context fails closed.
			if err := w.requireAdminMFAResetApprovalWorkEpochs(ctx, participant, candidate, original); err == nil || w.state.failed == nil {
				t.Fatal("invalid Work did not fail closed")
			}
			if w.state.binding != b || w.state.featureCommitCommand == nil || *w.state.featureCommitCommand != command || !reflect.DeepEqual(*w.state.feature, r) {
				t.Fatal("authority check replaced original Work scope")
			}
		})
	}
	if err := (Work{}).requireAdminMFAResetApprovalWorkEpochs(t.Context(), nil, identity.Command{}, adminMFAResetApprovalWorkOriginal{}); err == nil {
		t.Fatal("zero Work admitted")
	}
}
