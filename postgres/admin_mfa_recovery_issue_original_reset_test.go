package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Models authoritative retained kernel history only, not reconstructed native
// reset payload, administrator authentication or recovery capability issuance.
func recoveryIssueResetHistoryFixture(t *testing.T) (identity.CommandBinding, identity.CommandID, identity.CascadeID, commandObservation, CommandPlan, [32]byte) {
	t.Helper()
	binding, registration, life, receipt := factorResetWorkFixture()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation})
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{9}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	plan := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, registration.Contributor,
	}, Feature: &registration, SubjectType: "factor_authority", Lifecycle: &life, Audits: []AuditPlan{{EventType: binding.OperationID,
		SchemaVersion: 1, BindingDigest: [32]byte{4}, RetentionClass: "protected", RetentionPolicyVersion: 1,
		Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}}}
	wire, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	cascade := identity.LifecycleCascadeAdmission{CascadeID: "AAAAAAAAAAAAAAAAAAAABQ", Generation: 1, Kind: identity.FactorResetCascade,
		TenantID: binding.TenantID, UserID: binding.UserID, AuthorityVersion: 8, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending}
	for _, owner := range identity.FactorResetConsumers() {
		cascade.Owners = append(cascade.Owners, identity.RevocationOwnerReceipt{Owner: owner, Status: identity.RevocationPending})
	}
	body, err := encodeJournalResult(claim, identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "reset-audit", Feature: &receipt, Cascade: &cascade})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	state, class, version := "committed", "committed", int32(1)
	observed := commandObservation{tenant: string(binding.TenantID), purpose: binding.OperationID, scope: claim.safeFields,
		fingerprint: fingerprint[:], fingerprintKeyVersion: 2, state: &state, class: &class, until: &now, now: now, resultVersion: &version, result: body, plan: wire}
	issue := binding
	issue.CommandID, issue.ActorID = "AAAAAAAAAAAAAAAAAAAAAg", "new-recovery-administrator"
	issue.OperationID, issue.SchemaID = "identity.admin.mfa-recovery-issue", "mfa-admin-recovery-issue"
	issue.PolicyID, issue.PolicyVersion = "current-issue-policy", 17
	return issue, binding.CommandID, cascade.CascadeID, observed, plan, key
}

func TestAdminMFARecoveryIssueRequiresOriginalCommittedResetWithPendingCascade(t *testing.T) {
	issue, reset, cascade, observed, _, key := recoveryIssueResetHistoryFixture(t)
	if err := validateAdminMFARecoveryIssueResetHistory(issue, reset, 8, cascade, 1, observed, key); err != nil {
		t.Fatal("committed reset with pending consumers denied", err)
	}
	if err := validateAdminMFARecoveryIssueResetHistory(issue, reset, 8, cascade, 1, observed, [32]byte{}); err == nil {
		t.Fatal("missing retained historical key accepted")
	}
	for name, mutate := range map[string]func(*commandObservation){
		"pending":                       func(o *commandObservation) { state := "pending"; o.state = &state },
		"aborted":                       func(o *commandObservation) { state := "aborted"; o.state = &state },
		"retired":                       func(o *commandObservation) { o.retired = true },
		"no receipt":                    func(o *commandObservation) { o.result = nil },
		"no native plan":                func(o *commandObservation) { o.plan = nil },
		"zero fingerprint":              func(o *commandObservation) { o.fingerprint = make([]byte, 32) },
		"fingerprint not bound to plan": func(o *commandObservation) { o.fingerprint = bytes.Repeat([]byte{1}, 32) },
		"missing key version":           func(o *commandObservation) { o.fingerprintKeyVersion = 0 },
		"generated profile":             func(o *commandObservation) { profile := int16(4); o.preparationProfile = &profile },
		"unattached declaration":        func(o *commandObservation) { o.declaration = bytes.Clone(o.plan) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := observed
			mutate(&changed)
			if err := validateAdminMFARecoveryIssueResetHistory(issue, reset, 8, cascade, 1, changed, key); err == nil {
				t.Fatal("incomplete/other history established original commitment")
			}
		})
	}
}

func TestAdminMFARecoveryIssueSourceFieldBindsCompleteOriginalCorrelation(t *testing.T) {
	issue, reset, cascade, _, _, _ := recoveryIssueResetHistoryFixture(t)
	field, err := AdminMFARecoveryIssueOriginalResetField(issue, reset, 8, cascade, 1)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: issue, Operation: adminMFARecoveryIssueOperation(), Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	if !adminMFARecoveryIssueOriginalResetMatches(command, issue, field) {
		t.Fatal("original source field denied")
	}
	for _, values := range []struct {
		reset      identity.CommandID
		successor  uint64
		cascade    identity.CascadeID
		generation uint64
	}{
		{"AAAAAAAAAAAAAAAAAAAABA", 8, cascade, 1}, {reset, 9, cascade, 1}, {reset, 8, "AAAAAAAAAAAAAAAAAAAABg", 1}, {reset, 8, cascade, 2},
	} {
		changed, err := AdminMFARecoveryIssueOriginalResetField(issue, values.reset, values.successor, values.cascade, values.generation)
		if err != nil {
			t.Fatal(err)
		}
		if adminMFARecoveryIssueOriginalResetMatches(command, issue, changed) {
			t.Fatal("changed original reset correlation matched")
		}
	}
	otherTarget := issue
	otherTarget.UserID, otherTarget.RecordID = "other", "other"
	if err := validateAdminMFARecoveryIssueResetHistory(otherTarget, reset, 8, cascade, 1, commandObservation{}, [32]byte{1}); err == nil {
		t.Fatal("mere source locator established another target's reset")
	}
}

func TestAdminMFARecoveryIssueRejectsWrongResetTargetGenerationCascadeAndDeclaration(t *testing.T) {
	issue, reset, cascade, observed, plan, key := recoveryIssueResetHistoryFixture(t)
	for _, values := range []struct {
		reset      identity.CommandID
		successor  uint64
		cascade    identity.CascadeID
		generation uint64
	}{
		{"AAAAAAAAAAAAAAAAAAAABA", 8, cascade, 1}, {reset, 9, cascade, 1}, {reset, 8, "AAAAAAAAAAAAAAAAAAAABg", 1}, {reset, 8, cascade, 2},
	} {
		if err := validateAdminMFARecoveryIssueResetHistory(issue, values.reset, values.successor, values.cascade, values.generation, observed, key); err == nil {
			t.Fatal("wrong original generation/cascade accepted")
		}
	}
	if !validAdminMFARecoveryIssueResetPlan(plan, 8) {
		t.Fatal("actual native reset declaration denied")
	}
	plan.Audits[0].RetentionClass = "standard"
	if validAdminMFARecoveryIssueResetPlan(plan, 8) {
		t.Fatal("unprotected reset declaration accepted")
	}
	_, _, _, _, plan, _ = recoveryIssueResetHistoryFixture(t)
	plan.SubjectType = "mfa_reset_approval"
	if validAdminMFARecoveryIssueResetPlan(plan, 8) {
		t.Fatal("approval capture substituted for reset")
	}
}

func TestAdminMFARecoveryIssueRequiresExactCascadeOriginNotCurrentConsumerCompletion(t *testing.T) {
	issue, reset, _, _, _, _ := recoveryIssueResetHistoryFixture(t)
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(reset))
	original := adminMFARecoveryIssueResetCascade{user: string(issue.UserID), command: string(reset), commandKey: key,
		operation: "identity.admin.mfa-reset", generation: "1", authority: "8", kind: "lifecycle.cascade.factor_reset", dimension: "factor",
		event: "factor.reset.v1", schema: 1, manifest: "identity-lifecycle-consumers-v1"}
	if !original.matches(issue, reset, 8, 1) {
		t.Fatal("actual factor-reset cascade origin denied")
	}
	for name, mutate := range map[string]func(*adminMFARecoveryIssueResetCascade){
		"target":           func(c *adminMFARecoveryIssueResetCascade) { c.user = "other" },
		"command":          func(c *adminMFARecoveryIssueResetCascade) { c.command = "AAAAAAAAAAAAAAAAAAAABA" },
		"command key":      func(c *adminMFARecoveryIssueResetCascade) { c.commandKey = []byte{1} },
		"operation":        func(c *adminMFARecoveryIssueResetCascade) { c.operation = "identity.mfa.disable" },
		"generation":       func(c *adminMFARecoveryIssueResetCascade) { c.generation = "2" },
		"factor authority": func(c *adminMFARecoveryIssueResetCascade) { c.authority = "9" },
		"kind":             func(c *adminMFARecoveryIssueResetCascade) { c.kind = "lifecycle.cascade.suspend" },
		"dimension":        func(c *adminMFARecoveryIssueResetCascade) { c.dimension = "user" },
		"identifier":       func(c *adminMFARecoveryIssueResetCascade) { id := "other"; c.identifier = &id },
		"event":            func(c *adminMFARecoveryIssueResetCascade) { c.event = "identity.suspended.v1" },
		"schema":           func(c *adminMFARecoveryIssueResetCascade) { c.schema++ },
		"manifest":         func(c *adminMFARecoveryIssueResetCascade) { c.manifest = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			mutate(&changed)
			if changed.matches(issue, reset, 8, 1) {
				t.Fatal("foreign cascade origin accepted")
			}
		})
	}
}

func TestAdminMFARecoveryIssueOriginalResetRequiresActualIssueWork(t *testing.T) {
	issue, reset, cascade, _, _, _ := recoveryIssueResetHistoryFixture(t)
	if err := (Work{}).RequireAdminMFARecoveryIssueOriginalReset(context.Background(), nil, identity.Command{}, reset, 8, cascade, 1); err == nil {
		t.Fatal("zero Work established reset commitment")
	}
	issue.OperationID, issue.SchemaID = "identity.admin.mfa-reset", "mfa-admin-reset"
	if _, err := AdminMFARecoveryIssueOriginalResetField(issue, reset, 8, cascade, 1); err == nil {
		t.Fatal("reset operation substituted for separate issue")
	}
}
