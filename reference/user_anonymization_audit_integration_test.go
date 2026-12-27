//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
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
	// A password compromise's operator reason is audit free text about the
	// credential owner, keyed by that user like every other reason: the
	// native owner stores it with append_record_free_text beside a record
	// carrying only the reference (proven in the compromise journey). The
	// audit worker must erase it with the user's other free text.
	compromise, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Add(-time.Hour), Action: "identity.password.mark_compromised", Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: "reference-audit-incident"}, Subject: audit.SubjectInput{Type: "credential", ID: disabled},
		Context: audit.ContextInput{TenantID: string(scope.TenantID)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"admin.reason": kernel.AuditFreeTextReference, "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	if compromise, err = redactor.Redact(ctx, compromise); err != nil {
		t.Fatal(err)
	}
	// A reference record needs its free text in the same transaction, as the
	// native owner writes them, so both go through audit.append_record and
	// audit.append_record_free_text in one transaction.
	canonical, err := audit.CanonicalJSON(compromise)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var appended int16
	if err := tx.QueryRow(ctx, `SELECT audit.append_record($1::text,$2::timestamptz,$3::timestamptz,NULLIF($4::text,''),$5::smallint,NULLIF($6::text,''),$7::text,$8::text,$9::text,$10::smallint,NULLIF($11::text,''),$12::bytea,$13::bytea)`,
		compromise.ID(), compromise.OccurredAt(), compromise.RecordedAt(), compromise.Context().TenantID(), compromise.Actor().Kind(), compromise.Actor().ID(), compromise.Subject().Type(), compromise.Subject().ID(),
		compromise.Action(), compromise.Outcome(), compromise.Context().CorrelationID(), canonical, digest[:]).Scan(&appended); err != nil || appended != 1 {
		_ = tx.Rollback(ctx)
		t.Fatal("seed the password compromise record", appended, err)
	}
	if _, err := tx.Exec(ctx, `SELECT audit.append_record_free_text($1::text,'admin.reason',$2::text,$3::text)`, compromise.ID(), string(scope.UserID), "reference compromise reason naming the user"); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("seed the password compromise reason as free text", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the password compromise record with its reason", err)
	}
	if found := referenceTablesHoldingText(t, ctx, f, "reference compromise reason naming the user", false); len(found) != 1 || found[0] != "audit.record_free_text" {
		t.Fatal("the seeded compromise reason is not held only as audit free text", found)
	}
	result, err := worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != auditpg.AuditAnonymizationApplied || result.RetainedRecords != 1 ||
		result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied || result.Acknowledgement.Record().ConsumerID != "audit" {
		t.Fatal("audit contribution with a retained legacy reason", string(result.State), result.RetainedRecords, err)
	}
	if found := referenceTablesHoldingText(t, ctx, f, "reference compromise reason naming the user", false); len(found) != 0 {
		t.Fatal("user anonymization left the password compromise reason readable", found)
	}
	t.Log("compromise reason erased by user anonymization: readable in no table")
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

// referenceTablesHoldingText scans every base table for text, as text and as
// hex-encoded bytes (bytea columns such as audit.records.canonical_record
// render as hex), and returns each table holding it. exceptFreeText skips
// audit.record_free_text, the one erasable place a reason may live.
func referenceTablesHoldingText(t *testing.T, ctx context.Context, f liveStores, text string, exceptFreeText bool) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT quote_ident(table_schema)||'.'||quote_ident(table_name) FROM information_schema.tables
 WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema') AND NOT ($1 AND table_schema='audit' AND table_name='record_free_text') ORDER BY 1`, exceptFreeText)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(names) == 0 {
		t.Fatal("list the tables to scan", err)
	}
	var found []string
	for _, name := range names {
		var hits int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+name+` t WHERE position($1 in t::text)>0 OR position(encode(convert_to($1,'UTF8'),'hex') in t::text)>0`, text).Scan(&hits); err != nil {
			t.Fatal("scan", name, err)
		}
		if hits != 0 {
			found = append(found, name)
		}
	}
	return found
}
