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
	pool    *pgxpool.Pool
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
		login := "NOLOGIN"
		if role == roles.Retention {
			login = "LOGIN"
		}
		if _, err := f.pool.Raw().Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" "+login+" NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"); err != nil {
			t.Fatal("create isolated audit retention role", err)
		}
	}
	// The retention pool logs in as the role itself; the disposable test
	// cluster trusts loopback logins.
	config := f.pool.Raw().Config().Copy()
	config.MaxConns, config.MinConns = 2, 0
	config.ConnConfig.User, config.ConnConfig.Password = roles.Retention, ""
	var err error
	if pool, err = pgxpool.NewWithConfig(ctx, config); err != nil {
		t.Fatal(err)
	}
	deps.AuditRetention = pool
	c.AuditRetentionDeletion = &reference.AuditRetentionDeletionConfiguration{Reasons: []string{"retention_alignment"}, RetentionRole: roles.Retention}
	return &referenceAuditRetentionRoles{roles: roles, updater: updater, pool: pool}
}

// installReferenceAuditRetentionGrants installs the native audit, legal-hold
// and retention-deletion grants after migrations; readiness requires them.
func installReferenceAuditRetentionGrants(t *testing.T, ctx context.Context, f liveStores, selected *referenceAuditRetentionRoles) {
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
}

func proveReferenceAuditRetentionDeletion(t *testing.T, ctx context.Context, f liveStores, server *reference.Server, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, holds *referenceAuditLegalHoldPolicy, selected *referenceAuditRetentionRoles, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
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
	// The policy keeps standard records 90 days and protected ones 365.
	appendAged := func(age time.Duration, protected bool) string {
		t.Helper()
		at := time.Now().UTC().Add(-age).Truncate(time.Microsecond)
		builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return at }})
		if err != nil {
			t.Fatal(err)
		}
		input := audit.RecordInput{Action: "identity.user.update", OccurredAt: at, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
			Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "user-1"}, Subject: audit.SubjectInput{Type: "retention_proof", ID: "user-1"},
			Context: audit.ContextInput{TenantID: tenant}, Changes: audit.ChangeSetInput{NoChange: true}}
		rules := audit.RedactionRules{}
		if protected {
			input.Attributes = map[string]string{"retention.class": "protected"}
			rules.AllowedAttributes = []string{"retention.class"}
		}
		record, err := builder.Build(input)
		if err != nil {
			t.Fatal(err)
		}
		redactor, err := audit.NewRedactor(rules)
		if err != nil {
			t.Fatal(err)
		}
		if record, err = redactor.Redact(ctx, record); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Append(ctx, record); err != nil {
			t.Fatal(err)
		}
		return record.ID()
	}
	heldID := appendAged(100*day, false)
	standardKept := appendAged(30*day, false)
	protectedKept := appendAged(200*day, true) // expired if it were standard
	standardGone := appendAged(100*day, false)
	protectedGone := appendAged(400*day, true)
	ids := []string{heldID, standardKept, protectedKept, standardGone, protectedGone}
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
	if status := hold("hold-retention-before", heldID, "retention-hold-before"); status != http.StatusOK {
		t.Fatal("create a hold over HTTPS", status)
	}
	if _, err := features.AuditRetentionDeletionPlan(ctx, "operator-a", identity.TenantID(tenant), time.Now().UTC().Add(time.Hour), 1000); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("plan with a future cutoff = %v", err)
	}
	cutoff := time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond)
	plan, err := features.AuditRetentionDeletionPlan(ctx, "operator-a", identity.TenantID(tenant), cutoff, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var planned []string
	for _, candidate := range plan.Candidates.Candidates() {
		if slices.Contains(ids, candidate.Record().ID()) {
			planned = append(planned, candidate.Record().ID())
		}
	}
	slices.Sort(planned)
	want := []string{standardGone, protectedGone}
	slices.Sort(want)
	if !slices.Equal(planned, want) {
		t.Fatalf("planned proof records %v, want only the two expired ones %v", planned, want)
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
	for id, want := range map[string]bool{heldID: true, standardKept: true, protectedKept: true, standardGone: false, protectedGone: false} {
		var exists bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit.records WHERE record_id = $1)`, id).Scan(&exists); err != nil || exists != want {
			t.Fatalf("proof record %s exists = %v, want %v (%v)", id, exists, want, err)
		}
	}
	if n := count(); n != 3 {
		t.Fatalf("%d proof records remain, want the held and two in-window ones", n)
	}
	// A hold created over HTTPS after planning moves the tenant's hold
	// checkpoint, so the planned deletion conflicts and deletes nothing.
	extra := appendAged(100*day, false) // an expired record for the second plan
	later, err := features.AuditRetentionDeletionPlan(ctx, "operator-a", identity.TenantID(tenant), time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.AuditRetentionDeletionConfirm(ctx, later.Digest, "operator-b", "retention_alignment", expires); err != nil {
		t.Fatal(err)
	}
	if status := hold("hold-retention-after", extra, "retention-hold-after"); status != http.StatusOK {
		t.Fatal("create a second hold over HTTPS", status)
	}
	if _, err := features.AuditRetentionDeletionDelete(ctx, later.Digest, "operator-a", 100); !errors.Is(err, auditpg.ErrRetentionDeletionConflict) {
		t.Fatalf("delete after a hold created over HTTPS = %v", err)
	}
	// The probe accepts the role's own login and refuses the owner's login
	// switched to it with SET ROLE, which keeps the owner's session authority.
	if err := reference.AuditRetentionDeletionProbe(ctx, selected.pool, selected.roles.Retention); err != nil {
		t.Fatal("probe refused the retention role's own login", err)
	}
	switched := f.pool.Raw().Config().Copy()
	switched.MaxConns, switched.MinConns = 1, 0
	switched.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+pgx.Identifier{selected.roles.Retention}.Sanitize())
		return err
	}
	setRole, err := pgxpool.NewWithConfig(ctx, switched)
	if err != nil {
		t.Fatal(err)
	}
	defer setRole.Close()
	if err := reference.AuditRetentionDeletionProbe(ctx, setRole, selected.roles.Retention); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("probe over a SET ROLE login = %v", err)
	}
	// Any missing grant, extra authority or other login refuses both
	// operations and readiness before touching data: authority comes from the
	// verified role and grants, not the pool object.
	retention := pgx.Identifier{selected.roles.Retention}.Sanitize()
	renamed := pgx.Identifier{selected.roles.Retention + "_x"}.Sanitize()
	const deletionRecord = `audit.append_retention_deletion_record(text, timestamptz, timestamptz, text, smallint, text, text, text, text, smallint, text, bytea, bytea)`
	const appendRecord = `audit.append_record(text, timestamptz, timestamptz, text, smallint, text, text, text, text, smallint, text, bytea, bytea)`
	const legallyHeld = `audit.record_legally_held(text, text, timestamptz, text, timestamptz)`
	for _, broken := range []struct{ name, apply, restore string }{
		{"deletion grant revoked", "REVOKE EXECUTE ON FUNCTION " + deletionRecord + " FROM " + retention, "GRANT EXECUTE ON FUNCTION " + deletionRecord + " TO " + retention},
		{"legal-hold evaluation revoked", "REVOKE EXECUTE ON FUNCTION " + legallyHeld + " FROM " + retention, "GRANT EXECUTE ON FUNCTION " + legallyHeld + " TO " + retention},
		{"confirmation insert revoked", "REVOKE INSERT ON audit.retention_deletion_confirmations FROM " + retention, "GRANT INSERT ON audit.retention_deletion_confirmations TO " + retention},
		{"ordinary append granted", "GRANT EXECUTE ON FUNCTION " + appendRecord + " TO " + retention, "REVOKE EXECUTE ON FUNCTION " + appendRecord + " FROM " + retention},
		{"writer membership granted", "GRANT " + pgx.Identifier{selected.roles.Writer}.Sanitize() + " TO " + retention, "REVOKE " + pgx.Identifier{selected.roles.Writer}.Sanitize() + " FROM " + retention},
		{"record delete granted", "GRANT DELETE ON audit.records TO " + retention, "REVOKE DELETE ON audit.records FROM " + retention},
		{"role creation granted", "ALTER ROLE " + retention + " CREATEROLE", "ALTER ROLE " + retention + " NOCREATEROLE"},
		{"audit function owned", "ALTER FUNCTION audit.reject_record_update() OWNER TO " + retention, "ALTER FUNCTION audit.reject_record_update() OWNER TO CURRENT_USER"},
		{"current_user differs from the configured role", "ALTER ROLE " + retention + " RENAME TO " + renamed, "ALTER ROLE " + renamed + " RENAME TO " + retention},
	} {
		if _, err := f.pool.Raw().Exec(ctx, broken.apply); err != nil {
			t.Fatal(broken.name, err)
		}
		if _, err := features.AuditRetentionDeletionPlan(ctx, "operator-a", identity.TenantID(tenant), time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond), 1000); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("plan with %s = %v", broken.name, err)
		}
		if r := server.Readiness(ctx); r.Ready || !slices.Contains(r.Failures, reference.ReadinessCode("native_unavailable")) {
			t.Fatalf("readiness with %s = %#v", broken.name, r)
		}
		if _, err := f.pool.Raw().Exec(ctx, broken.restore); err != nil {
			t.Fatal("restore", broken.name, err)
		}
		if r := server.Readiness(ctx); !r.Ready {
			t.Fatalf("readiness after restoring %s = %#v", broken.name, r)
		}
	}
}
