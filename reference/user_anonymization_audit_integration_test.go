//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const referenceAuditAnonymizationKeyVersion = 23

func referenceAuditAnonymizationKeys() *reference.UserAnonymizationAuditConfig {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceAuditAnonymizationKeyVersion, [32]byte{0x7b})
	if err != nil {
		panic(err) // a constant valid key
	}
	return &reference.UserAnonymizationAuditConfig{
		CurrentKeyVersion: referenceAuditAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceAuditAnonymizationKeyVersion: key},
	}
}

// proveReferenceAuditAnonymization seeds an admin password set record written
// before go-audit migration 000016, with the reason inside the digest-bound
// record, about a disabled password credential reference of the target. The
// composed credential source still finds it, so the consumer counts it as
// retained, acknowledges Applied and the identity owner applies the receipt.
func proveReferenceAuditAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationAudit()
	if err != nil {
		t.Fatal("user anonymization did not compose its mandatory audit worker", err)
	}
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	const disabled = "reference-audit-disabled-credential"
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES($1,$2,$3,1,'identity/password',2,false)`, string(scope.TenantID), string(scope.UserID), disabled); err != nil {
		t.Fatal("seed the target's disabled password credential", err)
	}
	sink, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Add(-time.Hour), Action: auditpg.AdminPasswordSetAction, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "reference-audit-admin"}, Subject: audit.SubjectInput{Type: "credential", ID: disabled},
		Context: audit.ContextInput{TenantID: string(scope.TenantID)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"admin.reason": "reference-audit-legacy-reason", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"admin.reason", "retention.class"}})
	if err != nil {
		t.Fatal(err)
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Append(ctx, record); err != nil {
		t.Fatal("seed the legacy admin password set record", err)
	}
	result, err := worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != auditpg.AuditAnonymizationApplied || result.RetainedRecords != 1 ||
		result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied || result.Acknowledgement.Record().ConsumerID != "audit" {
		t.Fatal("audit contribution with a retained legacy reason", string(result.State), result.RetainedRecords, err)
	}
	if status, err := worker.Status(ctx, scope); err != nil || status.RetainedRecords != 1 || status.Acknowledgement.Record().Digest != result.Acknowledgement.Record().Digest {
		t.Fatal("audit status changed the original evidence", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != result.Acknowledgement.Record().Digest || applied.EvidenceKeyVersion != referenceAuditAnonymizationKeyVersion {
		t.Fatal("apply the audit acknowledgement", err)
	}
	if again, err := worker.ApplicationStatus(ctx, scope); err != nil || again != applied {
		t.Fatal("read the audit application", err)
	}
}
