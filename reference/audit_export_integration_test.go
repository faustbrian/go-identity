//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReferencePostgresAuthenticatedAuditExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		auditSearch: true, auditInvestigationIntents: true, auditExport: true, completionCommitFault: true,
	}, true)
}

func proveReferenceAuditExport(t *testing.T, ctx context.Context, f liveStores, investigator reference.AuditInvestigator, pools *referenceAuditGetPolicy, policy *referenceAuditSearchPolicy, actor identity.UserID, token session.Token, csrf string, page reference.AuditSearchResult, record audit.Record, subject identity.SubjectID, from time.Time, sink *auditpg.Store) audit.Record {
	t.Helper()
	grants, err := auditpg.AuditExportArtifactPrivilegeSQL(pools.roles)
	if err != nil {
		t.Fatal("resolve restricted native export artifact grants", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("grant migrated export artifact routines", err)
	}
	proof, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal("parse original investigator CSRF proof", err)
	}
	cookie, err := token.Reveal()
	if err != nil {
		t.Fatal("recover original cookie only for disclosure exclusion checks", err)
	}
	policy.mu.Lock()
	policy.exportInvestigation = page.InvestigationID
	policy.mu.Unlock()
	t.Cleanup(func() {
		policy.mu.Lock()
		policy.exportInvestigation = ""
		policy.exportDenyTarget = false
		policy.exportDenyField = false
		policy.exportDenyEvent = false
		policy.mu.Unlock()
	})
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		out, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal("construct explicit native export retry key", err)
		}
		return out
	}
	request := reference.AuditExportRequest{
		TenantID: otpTenant, InvestigationID: page.InvestigationID, QueryDigest: page.QueryDigest,
		Format: reference.AuditExportJSONLines, MaximumRecords: 10, MaximumBytes: 1 << 20,
		Reason: "reviewed", IdempotencyKey: key("native-audit-export-jsonl"), CSRF: proof,
	}
	expectedJSONL := []byte(fmt.Sprintf("{\"recordId\":%q,\"tenantId\":%q,\"eventType\":%q,\"occurredAt\":%q,\"fields\":[{\"name\":\"actor.id\",\"value\":%q,\"redacted\":false}]}\n",
		record.ID(), otpTenant, record.Action(), record.OccurredAt().UTC().Format(time.RFC3339Nano), record.Actor().ID()))
	expectedCSV := []byte(fmt.Sprintf("recordId,tenantId,eventType,occurredAt,actor.id,actor.id.redacted\n%s,%s,%s,%s,%s,false\n",
		record.ID(), otpTenant, record.Action(), record.OccurredAt().UTC().Format(time.RFC3339Nano), record.Actor().ID()))
	excluded := []string{string(subject), cookie, csrf}
	assertNoSecrets := func(data []byte) {
		t.Helper()
		for _, secret := range excluded {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("native export or durable evidence disclosed a hidden subject, cookie or CSRF proof")
			}
		}
	}
	readOutput := func(result reference.AuditExportResult, expected []byte) {
		t.Helper()
		if result.Stream == nil {
			t.Fatal("authorized native export returned no owned stream")
		}
		data, readErr := io.ReadAll(io.LimitReader(result.Stream, (1<<20)+1))
		closeErr := result.Stream.Close()
		if readErr != nil || closeErr != nil || !bytes.Equal(data, expected) ||
			result.ContentLength != uint64(len(expected)) || result.ContentDigest != sha256.Sum256(expected) ||
			!result.AuditID.Valid() || result.AuditID == identity.AuditID(page.InvestigationID) || result.ContinuationCursor != "" {
			t.Fatal("native export changed exact encoded bytes, digest, length, distinct access ID or terminal continuation", readErr, closeErr)
		}
		assertNoSecrets(data)
	}
	counts := func() (int, int) {
		t.Helper()
		var events, artifacts int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.export' AND outcome=$3`, otpTenant, string(actor), int16(audit.OutcomeSucceeded)).Scan(&events); err != nil {
			t.Fatal("count exact native export access events", err)
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.audit_export_artifacts WHERE tenant_id=$1 AND actor_id=$2 AND investigation_id=$3`, otpTenant, string(actor), string(page.InvestigationID)).Scan(&artifacts); err != nil {
			t.Fatal("count exact native sealed export artifacts", err)
		}
		return events, artifacts
	}
	assertArtifact := func(result reference.AuditExportResult, expected []byte) {
		t.Helper()
		var storedActor, investigation string
		var queryDigest, requestDigest, manifest, sealed, canonical []byte
		var chunkCount, chunkIndex int
		err := f.pool.Raw().QueryRow(ctx, `SELECT a.actor_id,a.investigation_id,a.query_digest,a.request_digest,a.sealed_manifest,a.chunk_count,c.chunk_index,c.sealed,r.canonical_record
FROM audit.audit_export_artifacts a
JOIN audit.audit_export_artifact_chunks c ON c.tenant_id=a.tenant_id AND c.command_id=a.command_id
JOIN audit.records r ON r.tenant_id=a.tenant_id AND r.record_id=a.audit_record_id
WHERE a.tenant_id=$1 AND a.audit_record_id=$2`, otpTenant, string(result.AuditID)).Scan(
			&storedActor, &investigation, &queryDigest, &requestDigest, &manifest, &chunkCount, &chunkIndex, &sealed, &canonical)
		if err != nil || storedActor != string(actor) || investigation != string(page.InvestigationID) ||
			!bytes.Equal(queryDigest, page.QueryDigest[:]) || len(requestDigest) != 32 || bytes.Equal(requestDigest, make([]byte, 32)) ||
			len(manifest) < 28 || chunkCount != 1 || chunkIndex != 0 || len(sealed) <= len(expected) {
			t.Fatal("native export lost its exact actor/query and committed ciphertext association", err)
		}
		access, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
		if err != nil || access.ID() != string(result.AuditID) || access.Action() != "identity.audit.export" ||
			access.Outcome() != audit.OutcomeSucceeded || access.Actor().Kind() != audit.ActorHuman || access.Actor().ID() != string(actor) ||
			access.Context().TenantID() != string(otpTenant) || access.Subject().Type() != "audit_investigation" ||
			access.Subject().ID() != string(page.InvestigationID) || access.ReasonCode() != request.Reason {
			t.Fatal("native export lost its protected original-investigator access evidence", err)
		}
		commitment := sha256.New()
		_, _ = io.WriteString(commitment, "identity.audit.export/evidence/v1\x00")
		_, _ = commitment.Write(queryDigest)
		_, _ = commitment.Write(requestDigest)
		attributes := access.Attributes()
		if len(attributes) != 6 || attributes["identity.profile"] != "identity.security.v1" || attributes["command.id"] == "" ||
			attributes["retention.class"] != "protected" || attributes["result_count"] != "1" ||
			attributes["result_bytes"] != strconv.Itoa(len(expected)) || attributes["query_projection_digest"] != hex.EncodeToString(commitment.Sum(nil)) {
			t.Fatal("native export access evidence lost exact protected counters and keyed request linkage")
		}
		for _, data := range [][]byte{manifest, sealed, canonical} {
			assertNoSecrets(data)
			if bytes.Contains(data, expected) || bytes.Contains(data, []byte(record.ID())) || bytes.Contains(data, result.ContentDigest[:]) ||
				bytes.Contains(data, []byte(hex.EncodeToString(result.ContentDigest[:]))) {
				t.Fatal("durable native export disclosed source record, plaintext output or unkeyed content digest")
			}
		}
	}
	beforeEvents, beforeArtifacts := counts()
	first, err := investigator.AuditExport(ctx, request)
	if err != nil {
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); ok {
			t.Fatalf("export exact retained native investigation rejected field %q", invalid.Field)
		}
		t.Fatal("export exact retained native investigation as JSON Lines", err)
	}
	readOutput(first, expectedJSONL)
	assertArtifact(first, expectedJSONL)
	if events, artifacts := counts(); events != beforeEvents+1 || artifacts != beforeArtifacts+1 {
		t.Fatal("one successful native export did not commit exactly one protected access and one ciphertext artifact")
	}
	csvRequest := request
	csvRequest.Format = reference.AuditExportCSV
	csvRequest.IdempotencyKey = key("native-audit-export-csv")
	csvOutput, err := investigator.AuditExport(ctx, csvRequest)
	if err != nil || csvOutput.AuditID == first.AuditID {
		t.Fatal("independent CSV export lost its distinct protected access", err)
	}
	readOutput(csvOutput, expectedCSV)
	assertArtifact(csvOutput, expectedCSV)

	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return from.Add(90 * time.Second) }})
	if err != nil {
		t.Fatal("construct later matching native append chronology", err)
	}
	later, err := builder.Build(audit.RecordInput{
		OccurredAt: from.Add(time.Second), Action: record.Action(), Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: "audit-export-later-visible-actor"},
		Subject: audit.SubjectInput{Type: "user", ID: string(subject)}, Context: audit.ContextInput{TenantID: string(otpTenant)},
		Changes: audit.ChangeSetInput{NoChange: true}, Attributes: map[string]string{"retention.class": "protected"},
	})
	if err != nil {
		t.Fatal("build a later record matching the immutable original search", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class"}})
	if err != nil {
		t.Fatal("construct later append persistence redactor", err)
	}
	later, err = redactor.Redact(ctx, later)
	if err != nil {
		t.Fatal("redact later matching native record", err)
	}
	if _, err := sink.Append(ctx, later); err != nil {
		t.Fatal("append a new matching native PostgreSQL record after original export", err)
	}
	repeated, err := investigator.AuditExport(ctx, request)
	if err != nil || repeated.AuditID != first.AuditID {
		t.Fatal("same-key native export retry did not recover its original access ID", err)
	}
	readOutput(repeated, expectedJSONL)

	assertNoOutput := func(out reference.AuditExportResult) {
		t.Helper()
		if out.Stream != nil {
			_ = out.Stream.Close()
			t.Fatal("rejected native export returned an owned plaintext stream")
		}
		if out.ContentLength != 0 || out.ContentDigest != ([32]byte{}) || out.AuditID != "" || out.ContinuationCursor != "" {
			t.Fatal("rejected native export returned artifact metadata or a continuation")
		}
	}
	for _, change := range []func(*reference.AuditExportRequest){
		func(r *reference.AuditExportRequest) { r.MaximumBytes-- },
		func(r *reference.AuditExportRequest) { r.Format = reference.AuditExportCSV },
	} {
		changed := request
		change(&changed)
		out, err := investigator.AuditExport(ctx, changed)
		assertNoOutput(out)
		if _, conflict := errors.AsType[identity.ConflictError](err); !conflict {
			t.Fatal("changed native export intent reused an admitted retry key instead of conflicting", err)
		}
	}
	wrongProof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal("construct unrelated CSRF proof", err)
	}
	for _, retryKey := range []identity.IdempotencyKey{request.IdempotencyKey, key("native-audit-export-wrong-csrf")} {
		wrongCSRF := request
		wrongCSRF.CSRF = wrongProof
		wrongCSRF.IdempotencyKey = retryKey
		out, err := investigator.AuditExport(ctx, wrongCSRF)
		assertNoOutput(out)
		if err == nil {
			t.Fatal("wrong original-cookie CSRF admitted a new or cached native export")
		}
	}
	for _, grant := range []string{"target", "field", "event"} {
		policy.mu.Lock()
		policy.exportDenyTarget = grant == "target"
		policy.exportDenyField = grant == "field"
		policy.exportDenyEvent = grant == "event"
		policy.mu.Unlock()
		out, err := investigator.AuditExport(ctx, request)
		policy.mu.Lock()
		policy.exportDenyTarget = false
		policy.exportDenyField = false
		policy.exportDenyEvent = false
		policy.mu.Unlock()
		assertNoOutput(out)
		if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden {
			t.Fatal("cached native export disclosed original bytes after loss of a current grant", grant, err)
		}
	}
	if events, artifacts := counts(); events != beforeEvents+2 || artifacts != beforeArtifacts+2 {
		t.Fatal("retry, conflicting intent or denied native export created another success event or artifact")
	}
	denials, err := f.pool.Raw().Query(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND actor_id=$2 AND action='identity.audit.export' AND outcome=$3`, otpTenant, string(actor), int16(audit.OutcomeDenied))
	if err != nil {
		t.Fatal("read protected native export denials", err)
	}
	defer denials.Close()
	var deniedCount int
	for denials.Next() {
		var canonical []byte
		if err := denials.Scan(&canonical); err != nil {
			t.Fatal("read canonical export denial", err)
		}
		denied, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
		if err != nil || denied.Outcome() != audit.OutcomeDenied || denied.Actor().Kind() != audit.ActorHuman ||
			denied.Actor().ID() != string(actor) || denied.Context().TenantID() != string(otpTenant) ||
			denied.Subject().Type() != "audit_investigation" || denied.Subject().ID() != string(page.InvestigationID) || denied.ReasonCode() != request.Reason {
			t.Fatal("protected denial lost the original investigator and investigation or registered reason", err)
		}
		attrs := denied.Attributes()
		digest, digestErr := hex.DecodeString(attrs["query_projection_digest"])
		if len(attrs) != 4 || attrs["retention.class"] != "protected" || attrs["result_count"] != "0" || attrs["result_bytes"] != "0" ||
			digestErr != nil || len(digest) != 32 || bytes.Contains(canonical, []byte(record.ID())) || bytes.Contains(canonical, expectedJSONL) {
			t.Fatal("protected denial lost bounded metadata or retained private projection")
		}
		assertNoSecrets(canonical)
		deniedCount++
	}
	if denials.Err() != nil || deniedCount != 3 {
		t.Fatal("each authenticated grant withdrawal must commit one protected denial", deniedCount, denials.Err())
	}
	for _, restricted := range []*pgxpool.Pool{pools.reader, pools.writer} {
		for _, table := range []string{"audit.audit_export_artifacts", "audit.audit_export_artifact_chunks"} {
			var count int
			err := restricted.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count)
			denied, ok := errors.AsType[*pgconn.PgError](err)
			if !ok || denied.Code != "42501" {
				t.Fatal("native export routine grants exposed direct ciphertext table reads", err)
			}
		}
	}
	t.Run("protected append failure withholds the artifact", func(t *testing.T) {
		// Fail only the protected Audit writer in this disposable database.
		// Artifact staging has already run by the time this trigger is reached.
		if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION audit.test_reject_export_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'fixture-only protected append failure' USING ERRCODE = '23514'; END;
$$;
CREATE TRIGGER test_reject_export_event BEFORE INSERT ON audit.records
FOR EACH ROW WHEN (NEW.action = 'identity.audit.export') EXECUTE FUNCTION audit.test_reject_export_event()`); err != nil {
			t.Fatal("install isolated Audit append fault", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer stop()
			if _, err := f.pool.Raw().Exec(bounded, `DROP TRIGGER test_reject_export_event ON audit.records; DROP FUNCTION audit.test_reject_export_event()`); err != nil {
				t.Error("remove isolated Audit append fault", err)
			}
		})
		failed := request
		failed.IdempotencyKey = key("native-audit-export-protected-append-fault")
		out, err := investigator.AuditExport(ctx, failed)
		if out.Stream != nil {
			_ = out.Stream.Close()
			t.Fatal("rejected required append released an export stream")
		}
		if out.AuditID != "" || out.ContinuationCursor != "" || out.ContentLength != 0 || out.ContentDigest != ([32]byte{}) {
			t.Fatal("rejected required append released artifact metadata")
		}
		if unknown, ok := errors.AsType[identity.UnknownCommitError](err); !ok || unknown.CommandID == "" {
			t.Fatal("unconfirmed terminal audit lost the original command's unknown result", err)
		}
		if events, artifacts := counts(); events != beforeEvents+2 || artifacts != beforeArtifacts+2 {
			t.Fatal("rejected required append left a partial event or encrypted export")
		}
	})
	if f.completionFault != nil {
		retry := request
		retry.MaximumRecords = 1
		retry.IdempotencyKey = key("native-audit-export-lost-ack")
		f.completionFault.armed.Store(true)
		uncertain, err := investigator.AuditExport(ctx, retry)
		f.completionFault.armed.Store(false)
		assertNoOutput(uncertain)
		unknown, ok := errors.AsType[identity.UnknownCommitError](err)
		if !ok || unknown.CommandID == "" || !f.completionFault.hit.Load() {
			t.Fatal("an actual lost COMMIT response did not preserve the original command's unknown outcome", err)
		}
		if events, artifacts := counts(); events != beforeEvents+3 || artifacts != beforeArtifacts+3 {
			t.Fatal("database commit did not retain the export and its protected audit exactly once")
		}
		recovered, err := investigator.AuditExport(ctx, retry)
		if err != nil || len(recovered.ContinuationCursor) == 0 {
			t.Fatal("authorized exact retry did not recover the original committed export and continuation", err)
		}
		recovered.ContinuationCursor = "" // The shared content assertion checks a terminal result otherwise.
		readOutput(recovered, expectedJSONL)
		assertArtifact(recovered, expectedJSONL)
		if events, artifacts := counts(); events != beforeEvents+3 || artifacts != beforeArtifacts+3 {
			t.Fatal("same-key recovery duplicated a protected event or ciphertext")
		}
		t.Run("CSV retry retains the separate subject-field grant", func(t *testing.T) {
			proveReferenceAuditCSVReplayCurrentSubjectGrant(t, ctx, investigator, policy, sink, from, proof)
		})
	}
	return later
}

func proveReferenceAuditCSVReplayCurrentSubjectGrant(t *testing.T, ctx context.Context, investigator reference.AuditInvestigator, policy *referenceAuditSearchPolicy, sink *auditpg.Store, from time.Time, proof session.CSRFToken) {
	t.Helper()
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("create isolated user target", err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return from.Add(time.Minute) },
		IDGenerator: func() (string, error) { return "'=" + string(subject), nil }})
	if err != nil {
		t.Fatal("construct isolated CSV fixture", err)
	}
	row, err := builder.Build(audit.RecordInput{
		OccurredAt: from, Action: "identity.session.create", Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "synthetic-actor"}, Subject: audit.SubjectInput{Type: "user", ID: string(subject)},
		Context: audit.ContextInput{TenantID: string(otpTenant)}, Changes: audit.ChangeSetInput{NoChange: true},
	})
	if err != nil {
		t.Fatal("build exact opaque audit record", err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		t.Fatal("construct fixture redactor", err)
	}
	row, err = redactor.Redact(ctx, row)
	if err != nil {
		t.Fatal("redact fixture before persistence", err)
	}
	if _, err := sink.Append(ctx, row); err != nil {
		t.Fatal("persist exact opaque audit record", err)
	}
	predicate := [2]string{"audit_search_subject", string(subject)}
	policy.mu.Lock()
	policy.predicates[predicate] = true
	previousTarget, previousVisibility := policy.exportInvestigation, policy.subjectVisibleAt
	policy.subjectVisibleAt = from
	policy.mu.Unlock()
	t.Cleanup(func() {
		policy.mu.Lock()
		delete(policy.predicates, predicate)
		policy.exportInvestigation, policy.subjectVisibleAt = previousTarget, previousVisibility
		policy.exportDenySubject = false
		policy.mu.Unlock()
	})
	page, err := investigator.AuditSearch(ctx, reference.AuditSearchRequest{TenantID: otpTenant, From: from, To: from.Add(2 * time.Minute), Limit: 10,
		Predicates: reference.AuditIndexedPredicates{EventTypes: []string{"identity.session.create"}, SubjectIDs: []identity.UserID{identity.UserID(subject)}},
		Projection: reference.AuditProjectionSpec{Fields: []reference.AuditFieldName{reference.AuditResourceID}}})
	if err != nil || len(page.Records) != 1 || !page.InvestigationID.Valid() {
		t.Fatal("capture one retained user-target projection", err)
	}
	policy.mu.Lock()
	policy.exportInvestigation = page.InvestigationID
	policy.mu.Unlock()
	key, err := identity.NewIdempotencyKey([]byte("native-audit-export-csv-current-subject-grant"))
	if err != nil {
		t.Fatal("construct explicit CSV retry key", err)
	}
	request := reference.AuditExportRequest{TenantID: otpTenant, InvestigationID: page.InvestigationID, QueryDigest: page.QueryDigest,
		Format: reference.AuditExportCSV, MaximumRecords: 1, MaximumBytes: 1 << 20, Reason: "reviewed", IdempotencyKey: key, CSRF: proof}
	first, err := investigator.AuditExport(ctx, request)
	if err != nil || first.Stream == nil || !first.AuditID.Valid() {
		t.Fatal("authorized CSV must contain the retained resource projection", err)
	}
	data, readErr := io.ReadAll(first.Stream)
	closeErr := first.Stream.Close()
	if readErr != nil || closeErr != nil || !bytes.Contains(data, []byte(","+string(subject)+",false\n")) {
		t.Fatal("authorized CSV did not include the user-target value", readErr, closeErr)
	}
	policy.mu.Lock()
	policy.exportDenySubject = true
	policy.mu.Unlock()
	denied, err := investigator.AuditExport(ctx, request)
	if denied.Stream != nil {
		_ = denied.Stream.Close()
		t.Fatal("exact CSV retry disclosed a stream after the subject-field grant was withdrawn")
	}
	if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden || denied != (reference.AuditExportResult{}) {
		t.Fatal("exact CSV retry must return only the policy denial", err)
	}
}
