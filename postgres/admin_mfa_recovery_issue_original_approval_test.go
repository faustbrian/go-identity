package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Retained-kernel unit history only: not authenticated native capture, expiry,
// current epochs, committed original reset or actual capability issuance.
func originalRecoveryIssueApprovalFixture(t *testing.T) (identity.Command, identity.Command, commandObservation, CommandPlan, [32]byte) {
	t.Helper()
	op := adminMFARecoveryIssueOriginalCaptureOperation()
	b := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "approver", ActorKind: authorization.SubjectUser,
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "AAAAAAAAAAAAAAAAAAAAAQ", CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ", PolicyID: "recovery-policy", PolicyVersion: 3,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1}
	intent := identity.FeatureField{Name: "admin.mfa.recovery.issue.intent.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Repeat([]byte{7}, 32)}}
	capture, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{
		intent, {Name: "admin.mfa.recovery.issue.approval.capture.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Repeat([]byte{8}, 32)}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	issuing := b
	issueOp := adminMFARecoveryIssueOriginalIssueOperation()
	issuing.CommandID, issuing.ActorID, issuing.RecordID, issuing.CorrelationID = "AAAAAAAAAAAAAAAAAAAAAg", "administrator", "target", "AAAAAAAAAAAAAAAAAAAAAg"
	issuing.OperationID, issuing.SchemaID = issueOp.OperationID, issueOp.SchemaID
	issue, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: issuing, Operation: issueOp, Fields: []identity.FeatureField{intent}})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{9}
	claim, err := prepareClaim(capture, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	registration := FeatureRegistration{Contributor: native, Operation: op}
	life := LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}
	plan := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, native,
	}, Feature: &registration, SubjectType: "mfa_recovery_issue_approval", Lifecycle: &life, Audits: []AuditPlan{{
		EventType: op.OperationID, SchemaVersion: 1, BindingDigest: [32]byte{6}, RetentionClass: "protected",
		RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true,
	}}}
	wire, err := encodeFeaturePlan(b, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-original", Feature: &identity.FeatureReceipt{Operation: op, AfterVersion: 1}}
	body, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	state, class, version := "committed", "committed", int32(1)
	observed := commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: claim.safeFields, fingerprint: fingerprint[:], fingerprintKeyVersion: 2,
		state: &state, class: &class, until: &now, now: now, resultVersion: &version, result: body, plan: wire}
	return issue, capture, observed, plan, key
}

func TestRecoveryIssueOriginalApprovalAuthenticatesRetainedCaptureNotReset(t *testing.T) {
	issue, capture, observed, _, key := originalRecoveryIssueApprovalFixture(t)
	if err := validateAdminMFARecoveryIssueOriginalApproval(issue, capture, observed, key); err != nil {
		t.Fatal("exact committed issue-only original denied", err)
	}
	for _, wrongKey := range [][32]byte{{}, {1}} {
		if validateAdminMFARecoveryIssueOriginalApproval(issue, capture, observed, wrongKey) == nil {
			t.Fatal("missing/replacement key authenticated original capture")
		}
	}
	_, resetCapture, _, _, _ := originalResetApprovalReceiptFixture(t)
	if _, ok := adminMFARecoveryIssueOriginalCaptureCommand(issue, resetCapture); ok {
		t.Fatal("reset approval substituted for issue approval")
	}
	spec, _ := capture.Feature()
	spec.Fields[0].Value.Bytes[0] ^= 1
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if validateAdminMFARecoveryIssueOriginalApproval(issue, changed, observed, key) == nil {
		t.Fatal("changed original capture authenticated by stale retained HMAC")
	}
}

func TestRecoveryIssueApprovalCaptureEncoderAcceptsOnlyClosedOriginalPlan(t *testing.T) {
	_, capture, _, plan, _ := originalRecoveryIssueApprovalFixture(t)
	spec, _ := capture.Feature()
	const retainedSubject = "mfa_recovery_issue_approval"
	if plan.SubjectType != retainedSubject {
		t.Fatal("fixture did not exercise the native capture subject")
	}
	for name, modify := range map[string]func(*CommandPlan){
		"wrong subject": func(p *CommandPlan) { p.SubjectType = "factor" },
		"wrong event":   func(p *CommandPlan) { p.Lifecycle.EventType = "factor.recovery_capability_issued.v1" },
		"wrong audit":   func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := plan
			life := *plan.Lifecycle
			changed.Lifecycle = &life
			changed.Audits = append([]AuditPlan(nil), plan.Audits...)
			modify(&changed)
			if _, err := encodeFeaturePlan(spec.Binding, [32]byte{1}, changed); err == nil {
				t.Fatal("capture declaration admitted outside its closed original plan")
			}
		})
	}
}

func TestRecoveryIssueOriginalApprovalRejectsForeignIntentAndClosedCaptureProfile(t *testing.T) {
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"self approval":     func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "administrator" },
		"target approval":   func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "target" },
		"foreign target":    func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "other" },
		"foreign tenant":    func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other" },
		"foreign policy":    func(s *identity.FeatureCommandSpec) { s.Binding.PolicyVersion++ },
		"wrong record":      func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "target" },
		"wrong correlation": func(s *identity.FeatureCommandSpec) { s.Binding.CorrelationID = "other" },
		"issue command reused": func(s *identity.FeatureCommandSpec) {
			s.Binding.CommandID = "AAAAAAAAAAAAAAAAAAAAAg"
			s.Binding.RecordID, s.Binding.CorrelationID = string(s.Binding.CommandID), string(s.Binding.CommandID)
		},
		"missing intent": func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:1] },
		"extra field": func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "other", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
		},
		"other intent": func(s *identity.FeatureCommandSpec) {
			for i := range s.Fields {
				if s.Fields[i].Name == "admin.mfa.recovery.issue.intent.digest" {
					s.Fields[i].Value.Bytes[0] ^= 1
				}
			}
		},
		"reset capture digest": func(s *identity.FeatureCommandSpec) {
			for i := range s.Fields {
				if s.Fields[i].Name == "admin.mfa.recovery.issue.approval.capture.digest" {
					s.Fields[i].Name = "admin.mfa.reset.approval.capture.digest"
				}
			}
		},
		"zero capture digest": func(s *identity.FeatureCommandSpec) {
			for i := range s.Fields {
				if s.Fields[i].Name == "admin.mfa.recovery.issue.approval.capture.digest" {
					clear(s.Fields[i].Value.Bytes)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			issue, capture, _, _, _ := originalRecoveryIssueApprovalFixture(t)
			spec, _ := capture.Feature()
			mutate(&spec)
			changed, err := identity.NewFeatureCommand(spec)
			if err != nil {
				return
			}
			if _, ok := adminMFARecoveryIssueOriginalCaptureCommand(issue, changed); ok {
				t.Fatal("foreign intent or nonclosed capture profile accepted")
			}
		})
	}
}

func TestRecoveryIssueOriginalApprovalRejectsUnknownRetiredAndSubstitutedJournal(t *testing.T) {
	for name, mutate := range map[string]func(*commandObservation){
		"retired":                       func(o *commandObservation) { o.retired = true },
		"pending":                       func(o *commandObservation) { s := "pending"; o.state = &s },
		"unknown":                       func(o *commandObservation) { o.state = nil },
		"not committed":                 func(o *commandObservation) { s := "not-committed"; o.class = &s },
		"foreign purpose":               func(o *commandObservation) { o.purpose = "identity.mfa.admin-reset-approval" },
		"foreign tenant":                func(o *commandObservation) { o.tenant = "other" },
		"foreign scope":                 func(o *commandObservation) { o.scope = nil },
		"foreign HMAC":                  func(o *commandObservation) { o.fingerprint = bytes.Repeat([]byte{1}, 32) },
		"missing retained key version":  func(o *commandObservation) { o.fingerprintKeyVersion = 0 },
		"overflow retained key version": func(o *commandObservation) { o.fingerprintKeyVersion = 1 << 32 },
		"missing plan":                  func(o *commandObservation) { o.plan = nil },
		"missing receipt":               func(o *commandObservation) { o.result = nil },
		"generated profile":             func(o *commandObservation) { p := int16(4); o.preparationProfile = &p },
		"generated declaration":         func(o *commandObservation) { o.declaration = bytes.Clone(o.plan) },
	} {
		t.Run(name, func(t *testing.T) {
			issue, capture, observed, _, key := originalRecoveryIssueApprovalFixture(t)
			mutate(&observed)
			if validateAdminMFARecoveryIssueOriginalApproval(issue, capture, observed, key) == nil {
				t.Fatal("unknown, retired or substituted journal authenticated")
			}
		})
	}
}

func TestRecoveryIssueOriginalApprovalRequiresExactCapturePlanNotResetOrIssuance(t *testing.T) {
	for name, mutate := range map[string]func(*CommandPlan){
		"reset event":          func(p *CommandPlan) { p.Lifecycle.EventType = "factor.reset_approval_recorded.v1" },
		"wrong subject":        func(p *CommandPlan) { p.SubjectType = "mfa_reset_approval" },
		"wrong generation":     func(p *CommandPlan) { p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 1, 2 },
		"wrong event index":    func(p *CommandPlan) { p.Lifecycle.EventIndex++ },
		"optional audit":       func(p *CommandPlan) { p.Audits[0].Required = false },
		"unprotected audit":    func(p *CommandPlan) { p.Audits[0].RetentionClass = "ordinary" },
		"wrong action":         func(p *CommandPlan) { p.Audits[0].EventType = "identity.admin.mfa-recovery-issue" },
		"extra capability":     func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"foreign native owner": func(p *CommandPlan) { p.Contributors[3].Owner = "identity/other/postgres" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, plan, _ := originalRecoveryIssueApprovalFixture(t)
			if !validAdminMFARecoveryIssueOriginalApprovalPlan(plan) {
				t.Fatal("exact capture plan denied")
			}
			mutate(&plan)
			if validAdminMFARecoveryIssueOriginalApprovalPlan(plan) {
				t.Fatal("wrong capture profile admitted")
			}
		})
	}
}

func TestRecoveryIssueOriginalApprovalRejectsDifferentReceiptGeneration(t *testing.T) {
	issue, capture, observed, _, key := originalRecoveryIssueApprovalFixture(t)
	spec, _ := capture.Feature()
	claim, err := prepareClaim(capture, key)
	if err != nil {
		t.Fatal(err)
	}
	observed.result, err = encodeJournalResult(claim, identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-original", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 1, AfterVersion: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if validateAdminMFARecoveryIssueOriginalApproval(issue, capture, observed, key) == nil {
		t.Fatal("wrong approval creation receipt authenticated")
	}
}

func TestRecoveryIssueOriginalApprovalRequiresCurrentUnchangedApplyCustody(t *testing.T) {
	for _, mode := range []string{"reconstructed", "foreign-owner", "commit-only", "returned", "missing-original", "missing-key-source", "nil-context", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			issue, capture, _, _, _ := originalRecoveryIssueApprovalFixture(t)
			spec, _ := issue.Feature()
			owner := &scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}
			registration := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: spec.Operation}
			// Fixture-only lifecycle: this fence does not select actual issuance semantics.
			life := LifecyclePlan{EventType: "test.issue.v1", AfterVersion: 1}
			frozen := &admittedKernelPlan{binding: spec.Binding, feature: &registration, lifecycle: &life, fingerprint: [32]byte{3}}
			w := Work{state: &workState{ctx: t.Context(), binding: spec.Binding, feature: &registration, generation: 1, featureInvocation: owner, featureApplying: true, featureApplyCommand: &issue, lifecycle: &workLifecycle{plan: life}, execution: &domainExecution{reservation: &reservationState{plan: frozen, journal: journalReservation{generation: 1}}}}}
			candidate, participant, ctx := issue, FeatureExecutionContributor(owner), context.Context(t.Context())
			switch mode {
			case "reconstructed":
				candidate, _ = identity.NewFeatureCommand(spec)
			case "foreign-owner":
				participant = &scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}
			case "commit-only":
				w.state.featureApplying, w.state.featureCommitting = false, true
				w.state.featureCommitCommand = &issue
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
			}
			//glippy:ignore nil-flow -- The nil-context case proves invalid custody still poisons Work.
			if err := w.RequireAdminMFARecoveryIssueOriginalApproval(ctx, participant, candidate, capture); err == nil || w.state.failed == nil {
				t.Fatal("invalid issue custody did not poison Work")
			}
			if w.state.binding != spec.Binding {
				t.Fatal("capture lookup substituted current Work binding")
			}
		})
	}
}
