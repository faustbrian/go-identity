package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

func TestPrivacyExportAuditBindsOriginalCommandAndAllocatedExport(t *testing.T) {
	for _, variant := range []struct {
		name   string
		change func(Work, *audit.RecordInput)
	}{
		{name: "original export"},
		{name: "caller is not the aggregate", change: func(w Work, input *audit.RecordInput) {
			input.Subject.ID = string(w.state.binding.UserID)
			input.Attributes["aggregate.id"] = input.Subject.ID
		}},
		{name: "another valid export", change: func(_ Work, input *audit.RecordInput) {
			input.Subject.ID = "AwMDAwMDAwMDAwMDAwMDAw"
			input.Attributes["aggregate.id"] = input.Subject.ID
		}},
		{name: "different epoch", change: func(_ Work, input *audit.RecordInput) {
			input.Attributes["privacy.epoch"] = "3"
		}},
		{name: "noncanonical epoch", change: func(_ Work, input *audit.RecordInput) {
			input.Attributes["privacy.epoch"] = "02"
		}},
		{name: "unknown watermark", change: func(_ Work, input *audit.RecordInput) {
			input.Attributes["privacy.watermark_version"] = "2"
		}},
		{name: "unprotected", change: func(_ Work, input *audit.RecordInput) {
			input.Attributes["retention.class"] = "standard"
		}},
		{name: "unregistered extra attribute", change: func(_ Work, input *audit.RecordInput) {
			input.Attributes["error.code"] = "not_authorized"
		}},
		{name: "not a terminal recheck", change: func(w Work, _ *audit.RecordInput) {
			w.state.privacyAdmission.finalDone = false
		}},
		{name: "different timestamp", change: func(_ Work, input *audit.RecordInput) {
			input.OccurredAt = input.OccurredAt.Add(time.Microsecond)
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			w, command := privacyAdmissionFixture(t, &privacyAdmissionProbe{})
			// The plan is frozen before the locked export has an ID. The
			// adapter recomputes this same pre-allocation command digest.
			binding := w.state.binding
			digest := securityAuditScopeDigest(binding, nil, "user", string(binding.UserID), audit.ActorHuman, "identity-privacy-export-audit-binding-v1")
			plan := AuditPlan{EventType: "identity.privacy_export.request", SchemaVersion: 1, BindingDigest: digest,
				RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}
			if err := bindAuditPlans(w, []AuditPlan{plan}); err != nil {
				t.Fatal("could not declare protected original-scope privacy audit", err)
			}
			if err := runPrivacyExportAdmission(w.state.ctx, w, command, false); err != nil {
				t.Fatal(err)
			}
			privacyAdmissionStoredFixture(t, w, command)
			w.state.privacyReceipt.Snapshot.SchemaMajor = 1
			if err := runPrivacyExportAdmission(w.state.ctx, w, command, true); err != nil {
				t.Fatal(err)
			}
			_, base, _ := auditFixture(t)
			r := changedAudit(t, base, func(input *audit.RecordInput) {
				input.Action = plan.EventType
				input.OccurredAt = time.UnixMicro(w.state.privacyAllocation.requestedAtMicroseconds).UTC()
				input.Actor.ID = string(binding.ActorID)
				input.Subject = audit.SubjectInput{Type: "privacy_export", ID: string(w.state.privacyAllocation.exportID)}
				input.Context.TenantID = string(binding.TenantID)
				input.Context.CorrelationID = binding.CorrelationID
				input.Policy.PolicyID = binding.PolicyID
				input.Attributes["command.id"] = string(binding.CommandID)
				input.Attributes["aggregate.type"] = input.Subject.Type
				input.Attributes["aggregate.id"] = input.Subject.ID
				input.Attributes["retention.class"] = "protected"
				input.Attributes["privacy.epoch"] = "2"
				input.Attributes["privacy.watermark_version"] = "1"
				input.Changes = audit.ChangeSetInput{Redacted: true}
				if variant.change != nil {
					variant.change(w, input)
				}
			}, "", true)
			if variant.change != nil {
				if w.StageAudit(0, r) == nil || w.usable() == nil {
					t.Fatal("mismatched privacy audit did not poison the owning Work")
				}
				return
			}
			if err := w.StageAudit(0, r); err != nil {
				t.Fatal("same-Work export audit denied", err)
			}
			staged, err := w.StagedAudits()
			if err != nil || len(staged) != 1 || staged[0].Plan != plan || staged[0].Record.Subject().ID() != string(w.state.privacyAllocation.exportID) {
				t.Fatal("record did not preserve original plan and allocated export", err)
			}
			if got, err := AuditBindingDigest(binding, staged[0].Record); err != nil || got != plan.BindingDigest {
				t.Fatal("adapter could not recompute the original plan digest", err)
			}
		})
	}
}
