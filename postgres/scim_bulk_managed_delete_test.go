package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func managedSCIMBulkDeleteFixture(t *testing.T) admittedKernelPlan {
	t.Helper()
	plan := scimBulkUserMutationPlan(t, scimBulkUserMutationCase{
		operation: "identity.scim.user-delete", event: "identity.scim.user_deleted.v1", before: 4, after: 5,
	})
	plan.feature.Operation.SchemaID = "identity.scim.user-delete.managed-v1"
	plan.feature.Operation.SubjectRequirement = identity.FeatureSubjectUser
	plan.feature.Contributor.ContractID = "identity.scim.managed"
	plan.binding.SchemaID = plan.feature.Operation.SchemaID
	return plan
}

func TestSCIMBulkManagedDeleteBindsChildAuditToUserLifecycle(t *testing.T) {
	for _, correctOwner := range []bool{true, false} {
		name := "managed owner"
		if !correctOwner {
			name = "different owner"
		}
		t.Run(name, func(t *testing.T) {
			plan := managedSCIMBulkDeleteFixture(t)
			now := time.Unix(1700000000, 0).UTC()
			records, err := featureMutationAudits(t.Context(), &plan, now, "committed")
			if err != nil || len(records) != 1 {
				t.Fatal("managed Delete did not generate its protected child audit", err)
			}
			record := records[0]
			if record.Subject().Type() != "scim_bulk_child" || record.Subject().ID() != string(plan.binding.CommandID) || record.Context().CorrelationID() != plan.binding.CorrelationID {
				t.Fatal("the audit does not identify the original Bulk child and parent")
			}
			plan.audits[0].BindingDigest, err = FeatureAuditBindingDigest(plan.binding, plan.feature.Operation, plan.subjectType, record)
			if err != nil {
				t.Fatal(err)
			}
			if !correctOwner {
				plan.feature.Contributor = scimUserCreationDescriptor()
			}
			w, _, _ := auditFixture(t)
			w.state.binding, w.state.feature, w.state.subjectType = plan.binding, plan.feature, plan.subjectType
			if err := bindAuditPlans(w, plan.audits); err != nil {
				t.Fatal(err)
			}
			if err := w.StageAudit(0, record); err != nil {
				t.Fatal(err)
			}
			if err := bindLifecyclePlan(w, plan.lifecycle); err != nil {
				t.Fatal(err)
			}
			if err := w.StageLifecycle(0, now); err != nil {
				t.Fatal(err)
			}
			events, err := w.StagedLifecycle()
			if !correctOwner {
				if err == nil || len(events) != 0 {
					t.Fatal("the ordinary owner acquired the managed Delete lifecycle")
				}
				return
			}
			if err != nil || len(events) != 1 {
				t.Fatal("the managed child audit did not permit the User Delete lifecycle", err)
			}
			got := events[0]
			if got.CommandID != plan.binding.CommandID || got.SubjectType != "scim_user" || got.SubjectID != plan.binding.RecordID || got.EventType != plan.lifecycle.EventType || got.BeforeVersion != 4 || got.AfterVersion != 5 {
				t.Fatal("the lifecycle did not identify the original User projection and transition")
			}
		})
	}
}

func TestSCIMBulkManagedDeleteRequiresExactSubjectAndContributor(t *testing.T) {
	plan := managedSCIMBulkDeleteFixture(t)
	if !scimBulkUnavailablePlan(&plan) {
		t.Fatal("the original managed Delete cannot settle a known unavailable child")
	}
	plan.feature.Contributor = scimUserCreationDescriptor()
	if scimBulkUnavailablePlan(&plan) {
		t.Fatal("the ordinary owner acquired managed child settlement")
	}
	plan = managedSCIMBulkDeleteFixture(t)
	plan.feature.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
	if scimBulkUnavailablePlan(&plan) {
		t.Fatal("a managed Delete without a bound User acquired child settlement")
	}
}
