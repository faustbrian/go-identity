package postgres

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

// These commands exercise structural correlation only, not committed capture
// authentication. The original-journal tests own that independent prerequisite.
func recoveryIssueApproverFixture(t *testing.T) (identity.FeatureCommandSpec, FeatureRegistration, identity.FeatureCommandSpec, identity.User, UserAuthorizationAdmission) {
	t.Helper()
	op := adminMFARecoveryIssueOriginalIssueOperation()
	binding := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "issuer", ActorKind: authorization.SubjectUser,
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "target", PolicyID: "recovery-policy", PolicyVersion: 3,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "issue-1"}
	intent := identity.FeatureField{Name: "admin.mfa.recovery.issue.intent.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte{1}, make([]byte, 31)...)}}
	issue := identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{intent}}
	captureOp := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.admin-recovery-issue-approval",
		SchemaID: "mfa-admin-recovery-issue-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	captured := binding
	captured.CommandID = "AAAAAAAAAAAAAAAAAAAAAg"
	captured.RecordID, captured.CorrelationID = string(captured.CommandID), string(captured.CommandID)
	captured.OperationID, captured.SchemaID = captureOp.OperationID, captureOp.SchemaID
	captured.ActorID = "approver"
	capture := identity.FeatureCommandSpec{Binding: captured, Operation: captureOp, Fields: []identity.FeatureField{intent,
		{Name: "admin.mfa.recovery.issue.approval.capture.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte{2}, make([]byte, 31)...)}}}}
	registered := FeatureRegistration{Operation: op, Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
	user := identity.User{TenantID: "tenant", ID: "approver", Status: identity.StatusActive, Version: 7}
	auth := UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: "tenant", SubjectID: "approver", PolicyNamespace: "identity"}, Version: 11}
	return issue, registered, capture, user, auth
}

func recoveryIssueApproverCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestRecoveryIssueApproverRequiresExactCaptureActorAndNativeIssueScope(t *testing.T) {
	issue, registered, capture, user, auth := recoveryIssueApproverFixture(t)
	command, original := recoveryIssueApproverCommand(t, issue), recoveryIssueApproverCommand(t, capture)
	if !adminMFARecoveryIssueApproverScope(issue.Binding, registered, command, original, user, auth) {
		t.Fatal("original captured approver and exact native issuance rejected")
	}
	for name, mutate := range map[string]func(*identity.User, *UserAuthorizationAdmission){
		"issuer instead of approver":  func(u *identity.User, a *UserAuthorizationAdmission) { u.ID = "issuer"; a.Scope.SubjectID = "issuer" },
		"target instead of approver":  func(u *identity.User, a *UserAuthorizationAdmission) { u.ID = "target"; a.Scope.SubjectID = "target" },
		"unrelated third user":        func(u *identity.User, a *UserAuthorizationAdmission) { u.ID = "third"; a.Scope.SubjectID = "third" },
		"foreign user tenant":         func(u *identity.User, _ *UserAuthorizationAdmission) { u.TenantID = "other" },
		"inactive approver":           func(u *identity.User, _ *UserAuthorizationAdmission) { u.Status = identity.StatusDeleted },
		"missing user version":        func(u *identity.User, _ *UserAuthorizationAdmission) { u.Version = 0 },
		"foreign authority tenant":    func(_ *identity.User, a *UserAuthorizationAdmission) { a.Scope.TenantID = "other" },
		"issuer authority":            func(_ *identity.User, a *UserAuthorizationAdmission) { a.Scope.SubjectID = "issuer" },
		"target authority":            func(_ *identity.User, a *UserAuthorizationAdmission) { a.Scope.SubjectID = "target" },
		"missing authority":           func(_ *identity.User, a *UserAuthorizationAdmission) { a.Version = 0 },
		"missing authority namespace": func(_ *identity.User, a *UserAuthorizationAdmission) { a.Scope.PolicyNamespace = "" },
	} {
		t.Run(name, func(t *testing.T) {
			changedUser, changedAuth := user, auth
			mutate(&changedUser, &changedAuth)
			if adminMFARecoveryIssueApproverScope(issue.Binding, registered, command, original, changedUser, changedAuth) {
				t.Fatal("unrelated or malformed retained approver accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*FeatureRegistration){
		"foreign contributor":         func(r *FeatureRegistration) { r.Contributor.Owner = "identity/session/postgres" },
		"foreign contract":            func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.session.store" },
		"foreign contributor version": func(r *FeatureRegistration) { r.Contributor.Version++ },
		"reset operation":             func(r *FeatureRegistration) { r.Operation.OperationID = "identity.admin.mfa-reset" },
		"foreign schema":              func(r *FeatureRegistration) { r.Operation.SchemaVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := registered
			mutate(&changed)
			if adminMFARecoveryIssueApproverScope(issue.Binding, changed, command, original, user, auth) {
				t.Fatal("foreign native operation registration accepted")
			}
		})
	}
}

func TestRecoveryIssueApproverRejectsForeignCaptureAndIssueIntent(t *testing.T) {
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"foreign tenant":                   func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other" },
		"foreign target":                   func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "other" },
		"issuer capture":                   func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "issuer" },
		"target capture":                   func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "target" },
		"third actor":                      func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "third" },
		"workload capture":                 func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectAPIKey },
		"other policy":                     func(s *identity.FeatureCommandSpec) { s.Binding.PolicyID = "other" },
		"other policy revision":            func(s *identity.FeatureCommandSpec) { s.Binding.PolicyVersion++ },
		"target record instead of capture": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "target" },
		"other correlation":                func(s *identity.FeatureCommandSpec) { s.Binding.CorrelationID = "other" },
		"reset approval": func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID = "identity.mfa.admin-reset-approval"
			s.Binding.OperationID = s.Operation.OperationID
		},
		"different typed issue digest": func(s *identity.FeatureCommandSpec) { s.Fields[0].Value.Bytes = append([]byte{3}, make([]byte, 31)...) },
		"missing capture digest":       func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			issue, registered, capture, user, auth := recoveryIssueApproverFixture(t)
			mutate(&capture)
			if adminMFARecoveryIssueApproverScope(issue.Binding, registered, recoveryIssueApproverCommand(t, issue), recoveryIssueApproverCommand(t, capture), user, auth) {
				t.Fatal("capture from another issue, purpose or actor accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"reset": func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID = "identity.admin.mfa-reset"
			s.Binding.OperationID = s.Operation.OperationID
		},
		"workload issuer":     func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectAPIKey },
		"wrong target record": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			issue, registered, capture, user, auth := recoveryIssueApproverFixture(t)
			mutate(&issue)
			registered.Operation = issue.Operation
			if adminMFARecoveryIssueApproverScope(issue.Binding, registered, recoveryIssueApproverCommand(t, issue), recoveryIssueApproverCommand(t, capture), user, auth) {
				t.Fatal("non-issuance or nonhuman issue accepted")
			}
		})
	}
}

type recoveryIssueApproverParticipant struct{ scopeFeatureParticipant }

func (*recoveryIssueApproverParticipant) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

func TestRecoveryIssueApproverRequiresOriginalOpaqueApplyAndPoisonsRejection(t *testing.T) {
	for _, mode := range []string{"reconstructed", "foreign-owner", "commit-only", "returned", "missing-original", "nil-context", "cancelled", "foreign-approver", "missing-approval"} {
		t.Run(mode, func(t *testing.T) {
			issue, registered, capture, user, auth := recoveryIssueApproverFixture(t)
			command, original := recoveryIssueApproverCommand(t, issue), recoveryIssueApproverCommand(t, capture)
			owner := &recoveryIssueApproverParticipant{}
			// The guard does not prescribe an issue lifecycle/audit profile. The
			// surrounding owner supplies that separately selected plan.
			life := LifecyclePlan{}
			frozen := &admittedKernelPlan{binding: issue.Binding, feature: &registered, lifecycle: &life, fingerprint: [32]byte{3}}
			w := Work{state: &workState{ctx: t.Context(), binding: issue.Binding, feature: &registered, generation: 1,
				featureInvocation: owner, featureApplying: true, featureApplyCommand: &command, lifecycle: &workLifecycle{plan: life},
				execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}}}
			candidate, participant, ctx := command, FeatureExecutionContributor(owner), context.Context(t.Context())
			switch mode {
			case "reconstructed":
				candidate = recoveryIssueApproverCommand(t, issue)
			case "foreign-owner":
				participant = &recoveryIssueApproverParticipant{}
			case "commit-only":
				w.state.featureApplying, w.state.featureCommitting = false, true
				w.state.featureCommitCommand = &command
			case "returned":
				w.state.featureInvocation = nil
			case "missing-original":
				w.state.featureApplyCommand = nil
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "foreign-approver":
				user.ID, auth.Scope.SubjectID = "third", "third"
			case "missing-approval":
				original = identity.Command{}
			}
			//glippy:ignore nil-flow -- The nil-context case proves rejection before SQL without dropping the failed-Work assertion.
			if err := w.RequireAdminMFARecoveryIssueApproverAuthority(ctx, participant, candidate, original, user, auth); err == nil || w.state.failed == nil || w.state.sqlStarted {
				t.Fatal("invalid issue custody reached SQL or failed to poison Work")
			}
			if w.state.binding != issue.Binding || !reflect.DeepEqual(*w.state.feature, registered) ||
				mode != "missing-original" && (w.state.featureApplyCommand == nil || *w.state.featureApplyCommand != command) {
				t.Fatal("approver check retargeted the original issuance Work")
			}
		})
	}
	if err := (Work{}).RequireAdminMFARecoveryIssueApproverAuthority(t.Context(), nil, identity.Command{}, identity.Command{}, identity.User{}, UserAuthorizationAdmission{}); err == nil {
		t.Fatal("zero Work admitted")
	}
}
