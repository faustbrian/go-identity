package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func anonymizeSSOPreAuthIssueHistory(t *testing.T, tenant identity.TenantID) (identity.CommandBinding, identity.PreAuthTransactionID, commandObservation) {
	t.Helper()
	_, seed, plan, _ := finalFeatureFixture(t)
	spec, _ := seed.Feature()
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	spec.Operation = identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.preauth-issue", SchemaID: "session-preauth-issue-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	binding := spec.Binding
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.TenantID = tenant
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = spec.Operation.OperationID, spec.Operation.SchemaID, 1
	binding.UserID, binding.AnonymousFlowID, binding.RecordID = "", string(flow), string(flow)
	binding.ActorKind, binding.ActorID = authorization.SubjectServiceAccount, "browser-issuance-service"
	spec.Binding = binding
	oldContributor := plan.Feature.Contributor
	plan.Feature = &FeatureRegistration{Operation: spec.Operation, Contributor: sessionSnapshotContributor()}
	for i, c := range plan.Contributors {
		if c == oldContributor {
			plan.Contributors[i] = plan.Feature.Contributor
		}
	}
	plan.SubjectType = "preauth_transaction"
	plan.Lifecycle = &LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = spec.Operation.OperationID, "standard"
	now := time.Now().UTC().Truncate(time.Microsecond)
	audit, err := securityMutationAudit(t.Context(), binding, 0, 1, now, "committed", spec.Operation.OperationID, plan.SubjectType, binding.RecordID, "standard", true)
	if err != nil {
		t.Fatal(err)
	}
	plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(binding, spec.Operation, plan.SubjectType, audit)
	if err != nil {
		t.Fatal(err)
	}
	key := [32]byte{1}
	claim, err := prepareClaim(featureCodecCommand(t, spec), key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	wire, err := encodeFeaturePlan(binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "original-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}}
	receipt, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal(err)
	}
	state, class, version := "committed", "committed", int32(1)
	history := commandObservation{tenant: string(binding.TenantID), purpose: binding.OperationID, scope: claim.safeFields,
		fingerprint: fingerprint[:], fingerprintKeyVersion: 1, state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: receipt, plan: wire}
	return binding, flow, history
}

func TestAnonymizeSSOPreAuthIssueKeepsExactCommittedBinding(t *testing.T) {
	binding, flow, history := anonymizeSSOPreAuthIssueHistory(t, "test-tenant")
	for _, kind := range []string{"exact", "held", "other-tenant", "other-flow", "other-policy", "pending", "retired"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			tx := &anonymizeSessionUpdateTx{observation: history}
			work := UserAnonymizeSSORecoverySessionWork{state: &userAnonymizeSessionCommandState{ctx: ctx, tx: tx,
				scope: UserAnonymizeCascadeScope{TenantID: binding.TenantID, UserID: "anonymized-recipient"}, held: kind == "held"}}
			lookupFlow, policy := flow, binding.PolicyID
			switch kind {
			case "other-tenant":
				work.state.scope.TenantID = "other-tenant"
			case "other-flow":
				var err error
				lookupFlow, err = identity.NewPreAuthTransactionID()
				if err != nil {
					t.Fatal(err)
				}
			case "other-policy":
				policy = "other-browser-policy"
			case "pending":
				tx.observation.state = new("pending")
				tx.observation.result, tx.observation.resultVersion, tx.observation.class = nil, nil, nil
			case "retired":
				tx.observation.retired = true
			}
			got, err := work.CommittedSSOPreAuthIssue(t.Context(), binding.CommandID, lookupFlow, policy, binding.PolicyVersion)
			if kind == "exact" {
				if err != nil || got != binding || tx.reads != 1 {
					t.Fatal("terminal issue must retain its exact original anonymous binding", err)
				}
				return
			}
			var pending identity.InProgressError
			if got != (identity.CommandBinding{}) || err == nil || errors.As(err, &pending) != (kind == "pending") || kind == "held" && tx.reads != 0 {
				t.Fatal("denied, held, or unresolved browser issuance returned terminal custody", err)
			}
		})
	}
}
