//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReferencePostgresAuditRetentionDeletion(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditLegalHoldHTTP: true, auditRetentionDeletion: true,
	}, true)
}

// referenceAuditRetentionRoles names the isolated roles; the native grants
// are installed once the graph has applied the audit migrations.
type referenceAuditRetentionRoles struct {
	roles   auditpg.RoleNames
	updater string
}

// configureReferenceAuditRetentionDeletion provisions an isolated retention
// role and selects the offline operator over a pool that runs as it.
func configureReferenceAuditRetentionDeletion(t *testing.T, ctx context.Context, f liveStores, c *reference.StoreConfiguration, deps *reference.ReferenceDependencies) *referenceAuditRetentionRoles {
	t.Helper()
	var unique [6]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal(err)
	}
	prefix := "audit_retention_" + hex.EncodeToString(unique[:])
	roles := auditpg.RoleNames{Reader: prefix + "_reader", Writer: prefix + "_writer", Retention: prefix + "_retention"}
	updater := prefix + "_updater"
	all := []string{roles.Reader, roles.Writer, roles.Retention, updater}
	var pool *pgxpool.Pool
	t.Cleanup(func() {
		if pool != nil {
			pool.Close()
		}
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		for _, role := range all {
			quoted := pgx.Identifier{role}.Sanitize()
			_, _ = f.pool.Raw().Exec(bounded, "DROP OWNED BY "+quoted+"; DROP ROLE IF EXISTS "+quoted)
		}
	})
	for _, role := range all {
		if _, err := f.pool.Raw().Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
			t.Fatal("create isolated audit retention role", err)
		}
	}
	config := f.pool.Raw().Config().Copy()
	config.MaxConns, config.MinConns = 2, 0
	prior := config.AfterConnect
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		if prior != nil {
			if err := prior(ctx, conn); err != nil {
				return err
			}
		}
		_, err := conn.Exec(ctx, "SET ROLE "+pgx.Identifier{roles.Retention}.Sanitize())
		return err
	}
	var err error
	if pool, err = pgxpool.NewWithConfig(ctx, config); err != nil {
		t.Fatal(err)
	}
	deps.AuditRetention = pool
	c.AuditRetentionDeletion = &reference.AuditRetentionDeletionConfiguration{Reasons: []string{"retention_alignment"}}
	return &referenceAuditRetentionRoles{roles: roles, updater: updater}
}

func proveReferenceAuditRetentionDeletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, holds *referenceAuditLegalHoldPolicy, selected *referenceAuditRetentionRoles, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	var grants string
	for _, build := range []func() (string, error){
		func() (string, error) { return auditpg.PrivilegeSQL(selected.roles) },
		func() (string, error) { return auditpg.LegalHoldPrivilegeSQL(selected.roles, selected.updater) },
		func() (string, error) { return auditpg.RetentionDeletionPrivilegeSQL(selected.roles) },
	} {
		sql, err := build()
		if err != nil {
			t.Fatal(err)
		}
		grants += sql
	}
	if _, err := f.pool.Raw().Exec(ctx, grants); err != nil {
		t.Fatal("install native retention grants", err)
	}
	store, err := auditpg.NewRetentionPolicyStore(f.pool.Raw())
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	if _, err := store.Initialize(ctx, auditpg.RetentionPolicyDefaults{Standard: 90 * day, Protected: 365 * day}); err != nil {
		t.Fatal(err)
	}
	// The records live in the HTTPS tenant so a hold created over the
	// legal-hold routes can cover them.
	tenant := string(otpTenant)
	writer, err := auditpg.New(f.pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for range 4 {
		record, err := builder.Build(audit.RecordInput{Action: "identity.user.update", OccurredAt: time.Now().UTC(), Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
			Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "user-1"}, Subject: audit.SubjectInput{Type: "retention_proof", ID: "user-1"},
			Context: audit.ContextInput{TenantID: tenant}, Changes: audit.ChangeSetInput{NoChange: true}})
		if err != nil {
			t.Fatal(err)
		}
		if record, err = redactor.Redact(ctx, record); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(ctx, record); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, record.ID())
	}
	count := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id = $1 AND subject_type = 'retention_proof'`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// A hold created over the HTTPS routes before planning keeps its record
	// out of the plan, so the record survives deletion.
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	adminCookies, adminCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "retention-hold-administrator")
	holds.actors = []identity.UserID{organizationHumanFromSession(t, ctx, sessions, adminCookies, adminCSRF).user}
	hold := func(holdID, record, key string) int {
		t.Helper()
		body, err := json.Marshal(map[string]any{"holdID": holdID, "authority": "court_order", "reason": "litigation", "recordIDs": []string{record}})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/audit-retention/legal-hold/create", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", adminCSRF)
		request.Header.Set("Idempotency-Key", key)
		for _, cookie := range adminCookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	if status := hold("hold-retention-before", ids[0], "retention-hold-before"); status != http.StatusOK {
		t.Fatal("create a hold over HTTPS", status)
	}
	held := map[string]bool{ids[0]: true}
	cutoff := time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond)
	plan, err := features.AuditRetentionDeletionPlan(ctx, "operator-a", identity.TenantID(tenant), cutoff, 1000)
	if err != nil {
		t.Fatal(err)
	}
	planned := 0
	for _, candidate := range plan.Candidates.Candidates() {
		if held[candidate.Record().ID()] {
			t.Fatal("a record under an active legal hold was planned for deletion")
		}
		if slices.Contains(ids, candidate.Record().ID()) {
			planned++
		}
	}
	if planned != 3 {
		t.Fatalf("plan covers %d of the 3 unheld proof records", planned)
	}
	if _, err := features.AuditRetentionDeletionDelete(ctx, plan.Digest, "operator-a", 2); !errors.Is(err, auditpg.ErrRetentionDeletionUnconfirmed) {
		t.Fatalf("delete before confirmation = %v", err)
	}
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	if err := features.AuditRetentionDeletionConfirm(ctx, plan.Digest, "operator-b", "unlisted_reason", expires); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatalf("confirmation with an unlisted reason = %v", err)
	}
	if err := features.AuditRetentionDeletionConfirm(ctx, plan.Digest, "operator-a", "retention_alignment", expires); err == nil {
		t.Fatal("the planner confirmed its own plan")
	}
	if err := features.AuditRetentionDeletionConfirm(ctx, plan.Digest, "operator-b", "retention_alignment", expires); err != nil {
		t.Fatal(err)
	}
	total := len(plan.Candidates.Candidates())
	deleted, batches := 0, 0
	for {
		batch, err := features.AuditRetentionDeletionDelete(ctx, plan.Digest, "operator-a", 100)
		if err != nil {
			t.Fatal(err)
		}
		deleted += batch.Deleted
		batches++
		if batch.Complete {
			break
		}
	}
	var receipts int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.retention_deletion_receipts WHERE plan_digest = $1`, plan.Digest[:]).Scan(&receipts); err != nil || receipts != batches || deleted != total {
		t.Fatalf("receipts = %d of %d batches, deleted %d of %d, %v", receipts, batches, deleted, total, err)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d proof records remain, want only the held one", n)
	}
	var survives bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit.records WHERE record_id = $1)`, ids[0]).Scan(&survives); err != nil || !survives {
		t.Fatal("the held record did not survive deletion", err)
	}
	// A hold created over HTTPS after planning moves the tenant's hold
	// checkpoint, so the planned deletion conflicts and deletes nothing.
	later, err := features.AuditRetentionDeletionPlan(ctx, "operator-a", identity.TenantID(tenant), time.Now().UTC().Add(time.Minute).Truncate(time.Microsecond), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.AuditRetentionDeletionConfirm(ctx, later.Digest, "operator-b", "retention_alignment", expires); err != nil {
		t.Fatal(err)
	}
	if status := hold("hold-retention-after", ids[0], "retention-hold-after"); status != http.StatusOK {
		t.Fatal("create a second hold over HTTPS", status)
	}
	if _, err := features.AuditRetentionDeletionDelete(ctx, later.Digest, "operator-a", 100); !errors.Is(err, auditpg.ErrRetentionDeletionConflict) {
		t.Fatalf("delete after a hold created over HTTPS = %v", err)
	}
}
