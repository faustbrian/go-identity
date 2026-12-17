package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Kernel-unit retained history only; this fixture does not establish native
// approver authentication, durable capture or the composed reset journey.
func originalResetApprovalReceiptFixture(t *testing.T) (identity.CommandBinding, identity.Command, commandObservation, CommandPlan, [32]byte) {
	t.Helper()
	op := adminMFAResetOriginalApprovalOperation()
	b := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "approver", ActorKind: authorization.SubjectUser,
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "AAAAAAAAAAAAAAAAAAAAAQ", PolicyID: "recovery-policy", PolicyVersion: 3,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "approval-original"}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op,
		Fields: []identity.FeatureField{{Name: "admin.mfa.reset.approval.capture.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Repeat([]byte{7}, 32)}}}})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{9}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	reg := FeatureRegistration{Contributor: native, Operation: op}
	life := LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}
	plan := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, native,
	}, Feature: &reg, SubjectType: "mfa_reset_approval", Lifecycle: &life, Audits: []AuditPlan{{
		EventType: op.OperationID, SchemaVersion: 1, BindingDigest: [32]byte{6}, RetentionClass: "protected",
		RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true,
	}}}
	wire, err := encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-original",
		Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1}}
	body, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	state, class, version := "committed", "committed", int32(1)
	observed := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields,
		fingerprint: fingerprint[:], fingerprintKeyVersion: 2, state: &state, class: &class, until: &now, now: now,
		resultVersion: &version, result: body, plan: wire}
	reset := b
	reset.CommandID, reset.ActorID, reset.RecordID = "AAAAAAAAAAAAAAAAAAAAAg", "administrator", "target"
	reset.OperationID, reset.SchemaID = "identity.admin.mfa-reset", "mfa-admin-reset"
	return reset, command, observed, plan, key
}

func TestAdminMFAResetOriginalApprovalAuthenticatesCompleteCommandWithRetainedKey(t *testing.T) {
	reset, original, observed, _, key := originalResetApprovalReceiptFixture(t)
	if err := validateAdminMFAResetOriginalApproval(reset, original, observed, key); err != nil {
		t.Fatal("exact committed original denied", err)
	}
	for _, wrongKey := range [][32]byte{{}, {1}} {
		if err := validateAdminMFAResetOriginalApproval(reset, original, observed, wrongKey); err == nil {
			t.Fatal("missing/current replacement key authenticated old command")
		}
	}
	spec, _ := original.Feature()
	spec.Fields[0].Value.Bytes[0] ^= 1
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdminMFAResetOriginalApproval(reset, changed, observed, key); err == nil {
		t.Fatal("changed capture digest authenticated against original receipt")
	}
}

func TestAdminMFAResetOriginalApprovalRejectsIncompleteRetiredAndOtherHistory(t *testing.T) {
	for name, mutate := range map[string]func(*commandObservation){
		"retired":               func(o *commandObservation) { o.retired = true },
		"pending":               func(o *commandObservation) { value := "pending"; o.state = &value },
		"aborted":               func(o *commandObservation) { value := "aborted"; o.state = &value },
		"unknown":               func(o *commandObservation) { o.state = nil },
		"uncommitted class":     func(o *commandObservation) { value := "not-committed"; o.class = &value },
		"wrong tenant":          func(o *commandObservation) { o.tenant = "other" },
		"wrong purpose":         func(o *commandObservation) { o.purpose = "identity.impersonation.start" },
		"missing key version":   func(o *commandObservation) { o.fingerprintKeyVersion = 0 },
		"overflow key version":  func(o *commandObservation) { o.fingerprintKeyVersion = 1 << 32 },
		"foreign scope":         func(o *commandObservation) { o.scope = nil },
		"foreign fingerprint":   func(o *commandObservation) { o.fingerprint = bytes.Repeat([]byte{1}, 32) },
		"no plan":               func(o *commandObservation) { o.plan = nil },
		"no receipt":            func(o *commandObservation) { o.result = nil },
		"no result version":     func(o *commandObservation) { o.resultVersion = nil },
		"generated profile":     func(o *commandObservation) { value := int16(4); o.preparationProfile = &value },
		"generated declaration": func(o *commandObservation) { o.declaration = bytes.Clone(o.plan) },
	} {
		t.Run(name, func(t *testing.T) {
			reset, original, observed, _, key := originalResetApprovalReceiptFixture(t)
			mutate(&observed)
			if err := validateAdminMFAResetOriginalApproval(reset, original, observed, key); err == nil {
				t.Fatal("foreign or incomplete capture history authenticated")
			}
		})
	}
}

func TestAdminMFAResetOriginalApprovalRejectsForeignActorTargetPolicyAndOperation(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":          func(b *identity.CommandBinding) { b.TenantID = "other" },
		"target":          func(b *identity.CommandBinding) { b.UserID = "other" },
		"self approval":   func(b *identity.CommandBinding) { b.ActorID = "administrator" },
		"target approval": func(b *identity.CommandBinding) { b.ActorID = "target" },
		"API key actor":   func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"reset id reused": func(b *identity.CommandBinding) {
			b.CommandID = "AAAAAAAAAAAAAAAAAAAAAg"
			b.RecordID = string(b.CommandID)
		},
		"another reference":    func(b *identity.CommandBinding) { b.RecordID = "AAAAAAAAAAAAAAAAAAAABQ" },
		"other policy":         func(b *identity.CommandBinding) { b.PolicyID = "other" },
		"other policy version": func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"other operation":      func(b *identity.CommandBinding) { b.OperationID = "identity.impersonation.start" },
	} {
		t.Run(name, func(t *testing.T) {
			reset, original, _, _, _ := originalResetApprovalReceiptFixture(t)
			spec, _ := original.Feature()
			mutate(&spec.Binding)
			changed, err := identity.NewFeatureCommand(spec)
			if err != nil {
				return
			} // Constructor rejection also closes this input.
			if _, ok := adminMFAResetOriginalApprovalCommand(reset, changed); ok {
				t.Fatal("foreign original admitted")
			}
		})
	}
}

func TestAdminMFAResetOriginalApprovalRequiresExactNativeDeclaration(t *testing.T) {
	for name, mutate := range map[string]func(*CommandPlan){
		"no feature":    func(p *CommandPlan) { p.Feature = nil },
		"other subject": func(p *CommandPlan) { p.SubjectType = "factor" },
		"no lifecycle":  func(p *CommandPlan) { p.Lifecycle = nil },
		"another generation": func(p *CommandPlan) {
			copy := *p.Lifecycle
			copy.BeforeVersion = 1
			copy.AfterVersion = 2
			p.Lifecycle = &copy
		},
		"missing audit":       func(p *CommandPlan) { p.Audits = nil },
		"optional audit":      func(p *CommandPlan) { p.Audits[0].Required = false },
		"unprotected audit":   func(p *CommandPlan) { p.Audits[0].RetentionClass = "ordinary" },
		"foreign audit":       func(p *CommandPlan) { p.Audits[0].EventType = "identity.mfa.disable" },
		"missing contributor": func(p *CommandPlan) { p.Contributors = p.Contributors[:3] },
		"other contributor":   func(p *CommandPlan) { p.Contributors[3].Owner = "identity/impersonation/postgres" },
		"alternate effect":    func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"alternate counters":  func(p *CommandPlan) { p.CommandCounters = &CommandCounterPlan{} },
		"alternate state":     func(p *CommandPlan) { p.SessionBearerSourceVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, plan, _ := originalResetApprovalReceiptFixture(t)
			if !validAdminMFAResetOriginalApprovalPlan(plan) {
				t.Fatal("native original declaration denied")
			}
			mutate(&plan)
			if validAdminMFAResetOriginalApprovalPlan(plan) {
				t.Fatal("alternate native declaration admitted")
			}
		})
	}
}

func TestAdminMFAResetOriginalApprovalRejectsZeroAndNonInvokedWork(t *testing.T) {
	_, original, _, _, _ := originalResetApprovalReceiptFixture(t)
	if err := (Work{}).RequireAdminMFAResetOriginalApproval(context.Background(), nil, identity.Command{}, original); err == nil {
		t.Fatal("zero Work admitted")
	}
	w := Work{state: &workState{ctx: t.Context()}}
	if err := w.RequireAdminMFAResetOriginalApproval(t.Context(), nil, identity.Command{}, original); err == nil || w.state.failed == nil {
		t.Fatal("uninvoked Work was not poisoned")
	}
}

func TestAdminMFAResetOriginalApprovalRejectsWrongReceiptTransition(t *testing.T) {
	reset, original, observed, _, key := originalResetApprovalReceiptFixture(t)
	spec, _ := original.Feature()
	claim, err := prepareClaim(original, key)
	if err != nil {
		t.Fatal(err)
	}
	observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "audit-original", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 1, AfterVersion: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdminMFAResetOriginalApproval(reset, original, observed, key); err == nil {
		t.Fatal("another approval generation authenticated")
	}
}

func TestAdminMFAResetOriginalApprovalRequiresUnchangedResetApplyAndOwningKeySource(t *testing.T) {
	for _, mode := range []string{"reconstructed-reset", "foreign-owner", "commit-only", "returned", "missing-original", "missing-key-source", "nil-context", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			binding, original, _, _, _ := originalResetApprovalReceiptFixture(t)
			op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: binding.OperationID, SchemaID: binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			reset, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op})
			if err != nil {
				t.Fatal(err)
			}
			owner := &scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}
			feature := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
			life := LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}
			frozen := &admittedKernelPlan{binding: binding, feature: &feature, lifecycle: &life, fingerprint: [32]byte{3}}
			w := Work{state: &workState{ctx: t.Context(), binding: binding, feature: &feature, generation: 1,
				featureInvocation: owner, featureApplying: true, featureApplyCommand: &reset, lifecycle: &workLifecycle{plan: life},
				execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}}}
			candidate, participant, ctx := reset, FeatureExecutionContributor(owner), context.Context(t.Context())
			switch mode {
			case "reconstructed-reset":
				spec, _ := reset.Feature()
				candidate, err = identity.NewFeatureCommand(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "foreign-owner":
				participant = &scopeFeatureParticipant{operations: []identity.FeatureOperation{op}}
			case "commit-only":
				w.state.featureApplying = false
				w.state.featureCommitting = true
				w.state.featureCommitCommand = &reset
			case "returned":
				w.state.featureInvocation = nil
			case "missing-original":
				w.state.featureApplyCommand = nil
			case "missing-key-source": // The original Apply is intact; no owning coordinator can supply keys.
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			//glippy:ignore nil-flow -- the nil-context case proves a nil context fails closed.
			if err := w.RequireAdminMFAResetOriginalApproval(ctx, participant, candidate, original); err == nil || w.state.failed == nil {
				t.Fatal("invalid reset custody did not poison Work")
			}
			if w.state.binding != binding {
				t.Fatal("history lookup replaced current Work binding")
			}
		})
	}
}
