//go:build integration

package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// These are synthetic storage associations, not accepted password commands,
// signed primary records, authenticated callers or public sign-in acceptance.
// Native migrations and canonical MFA scope encoding are left unchanged.
func TestHistoricalPasswordContinuationPostgres(t *testing.T) {
	dsn := os.Getenv("IDENTITY_MFA_TEST_DSN")
	directory := os.Getenv("IDENTITY_POSTGRES_TEST_DATA_DIRECTORY")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		t.Fatal("explicit task-owned loopback identity_test cluster and exact data directory required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned fixture cluster unavailable", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("owned admin connection cleanup failed", err)
		}
	}()
	var actualDirectory string
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&actualDirectory); err != nil || actualDirectory != directory {
		t.Fatal("cluster is not the exact task-owned fixture")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	name := "mfa_password_history_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("create owned history database", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned history database cleanup failed", err)
		}
	}()
	config.Database = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal("native kernel migration backend", err)
	}
	runner, err := migrations.NewRunner(kernel.MigrationSource{}, backend)
	if err != nil {
		t.Fatal("native kernel migration runner", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("native kernel migration install", err)
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned history connection", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := conn.Close(cleanup); err != nil {
			t.Error("owned history connection cleanup failed", err)
		}
	}()
	passwordBase := PasswordContinuationMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}
	usernameBase := UsernameContinuationMigrationSource{Base: passwordBase, Version: 4}
	history, err := (PhoneContinuationMigrationSource{Base: usernameBase, Version: 5, UsernameSignin: true}).Load(ctx)
	if err != nil {
		t.Fatal("load native continuation history", err)
	}
	for _, migration := range history {
		if _, err := conn.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install native continuation history", migration.Name(), err)
		}
	}
	binding, plan, primaryDigest, original := historicalPasswordFixture(t)
	if !plan.ExpiresAt.Before(time.Now()) {
		t.Fatal("history fixture must already be expired")
	}
	seedHistoricalPasswordAssociations(t, ctx, conn, binding, plan, original)
	var engine, columns, indexes string
	var continuations, claims, journals, hotTenant int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_schema,table_name,ordinal_position)
  FROM information_schema.columns WHERE (table_schema='identity_mfa' AND table_name='continuations')
   OR (table_schema='identity' AND table_name IN('commands','identity_command_id_claims'))),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE (schemaname='identity_mfa' AND tablename='continuations')
     OR (schemaname='identity' AND tablename IN('commands','identity_command_id_claims'))),
 (SELECT count(*) FROM identity_mfa.continuations),
 (SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity_mfa.continuations WHERE tenant_id='tenant')`).Scan(&engine, &columns, &indexes, &continuations, &claims, &journals, &hotTenant); err != nil || continuations != 6001 || claims != 6011 || journals != claims || hotTenant != 4801 {
		t.Fatal("populated native storage fixture has unexpected cardinality", continuations, claims, journals, hotTenant, err)
	}
	t.Logf("engine=%s; continuations=%d claims=%d journals=%d hot-tenant-continuations=%d; columns:\n%s\nindexes:\n%s", engine, continuations, claims, journals, hotTenant, columns, indexes)
	t.Log("Synthetic insert-only storage proof: 6000 canonical sibling scopes across nine tenants, 4800 in the selected tenant; inactive factor authorities and suspended users are intentional retained history. Structural journal receipts are not accepted command receipts or signed password-primary evidence. Measurements use the normal planner, one connection, one discarded warmup and three warm client samples; they include the validator and decoding but exclude setup and EXPLAIN. Cold caches, churn, concurrency, admission, disposal composition and production-scale latency are not measured.")

	for _, name := range []string{"committed-original", "expired-terminal", "completed-terminal", "revoked-terminal", "pending-journal", "missing", "other-subject", "other-tenant", "other-purpose"} {
		t.Run(name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin owned history case", err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
				defer stop()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("owned history case rollback failed", err)
				}
			}()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal("bound history case", err)
			}
			bound, declared := binding, plan
			wantDenied, selectedRows := false, float64(1)
			var change string
			switch name {
			case "expired-terminal":
				change = `UPDATE identity_mfa.continuations SET state=4,version=2,attempts_remaining=0 WHERE tenant_id=$1 AND continuation_id=$2`
			case "completed-terminal":
				change = `UPDATE identity_mfa.continuations SET state=3,version=2,attempts_remaining=2 WHERE tenant_id=$1 AND continuation_id=$2`
			case "revoked-terminal":
				change = `UPDATE identity_mfa.continuations SET state=5,version=2,attempts_remaining=0 WHERE tenant_id=$1 AND continuation_id=$2`
			case "pending-journal":
				wantDenied = true
				if _, err := tx.Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(binding.TenantID), binding.OperationID, mustContinuationCommandBytes(string(binding.CommandID))); err != nil {
					t.Fatal("set ordinary pending storage case", err)
				}
			case "missing":
				wantDenied, selectedRows = true, 0
				change = `DELETE FROM identity_mfa.continuations WHERE tenant_id=$1 AND continuation_id=$2`
			case "other-subject":
				wantDenied = true
				declared.UserID = "other-user"
			case "other-tenant":
				wantDenied, selectedRows = true, 0
				bound.TenantID = "tenant-1"
			case "other-purpose":
				wantDenied, selectedRows = true, 0
				bound.OperationID, bound.SchemaID = "identity.username.signin", "username-signin"
			}
			if change != "" {
				if _, err := tx.Exec(ctx, change, string(binding.TenantID), string(plan.ID)); err != nil {
					t.Fatal("prepare ordinary historical storage state", err)
				}
			}
			before := snapshotHistoricalPasswordAssociation(t, ctx, tx, binding)
			observed := &historicalPasswordObservedTx{Tx: tx}
			var samples []time.Duration
			for sample := 0; sample < 4; sample++ {
				started := time.Now()
				err := VerifyHistoricalPasswordContinuation(ctx, observed, bound, declared, primaryDigest)
				elapsed := time.Since(started)
				if wantDenied {
					if !errors.Is(err, identity.ForbiddenError{}) {
						t.Fatal("ordinary absent or unrelated history was not denied", err)
					}
				} else if err != nil {
					t.Fatal("original committed historical association was refused", err)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			if observed.calls != 4 || len(observed.args) != 4 {
				t.Fatal("validator did not perform one bounded point query per call")
			}
			if after := snapshotHistoricalPasswordAssociation(t, ctx, tx, binding); after != before {
				t.Fatal("historical validation changed retained scope, attempts, journal or factor authority")
			}
			description, err := tx.Prepare(ctx, "", observed.sql)
			if err != nil {
				t.Fatal("describe actual production query bindings", err)
			}
			t.Logf("actual SQL=%s; binding-types=%T,%T,%T,%T parameter-OIDs=%v; selected=%g warm-validator-samples=%v", observed.sql, observed.args[0], observed.args[1], observed.args[2], observed.args[3], description.ParamOIDs, selectedRows, samples)
			proveHistoricalPasswordPointPlan(t, ctx, tx, observed.sql, observed.args, selectedRows)
		})
	}

	// This fixture-only expansion lets the historical verifier's compatibility
	// contract run before the optional erasure migration is installed above.
	// The native migrated-schema constraints are covered by the erasure owner.
	if _, err := conn.Exec(ctx, `ALTER TABLE identity_mfa.continuations
 ALTER COLUMN original_scope DROP NOT NULL,
 ADD COLUMN scope_erased_cascade_id text,
 ADD COLUMN scope_erased_generation identity.version,
 ADD COLUMN scope_erased_primary_digest bytea`); err != nil {
		t.Fatal("expand owned fixture for erased historical evidence", err)
	}
	for _, name := range []string{"erased-revoked", "erased-completed", "erased-expired", "erased-pending-attempt", "erased-challenged-attempt", "erased-missing-cascade", "erased-missing-generation", "erased-missing-primary-digest", "erased-zero-primary-digest", "erased-short-primary-digest", "erased-foreign-primary-digest", "erased-changed-factor-version", "erased-changed-policy-version", "erased-pending-journal", "erased-wrong-origin-generation", "erased-wrong-origin-fingerprint", "erased-other-child", "erased-other-user", "erased-other-source", "erased-other-scope-digest", "erased-other-issued", "erased-other-expires"} {
		t.Run(name, func(t *testing.T) {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin erased historical case", err)
			}
			defer tx.Rollback(context.Background())
			witness := continuationPrimaryHistoryDigest(primaryDigest, plan.PolicyVersion, plan.FactorVersion)
			if _, err := tx.Exec(ctx, `UPDATE identity_mfa.continuations
 SET original_scope=NULL,state=5,version=2,attempts_remaining=0,
 scope_erased_cascade_id='AQEBAQEBAQEBAQEBAQEBAQ',scope_erased_generation=1,scope_erased_primary_digest=$3
 WHERE tenant_id=$1 AND continuation_id=$2`, string(binding.TenantID), string(plan.ID), witness[:]); err != nil {
				t.Fatal("prepare disposed original historical association", err)
			}
			wantDenied := true
			bound, declared := binding, plan
			var change string
			switch name {
			case "erased-revoked":
				wantDenied = false
			case "erased-completed":
				wantDenied, change = false, "state=3"
			case "erased-expired":
				wantDenied, change = false, "state=4"
			case "erased-pending-attempt":
				wantDenied, change = false, "state=1,version=1,attempts_remaining=max_attempts"
			case "erased-challenged-attempt":
				wantDenied, change = false, "state=2,version=2,attempts_remaining=max_attempts-1"
			case "erased-missing-cascade":
				change = "scope_erased_cascade_id=NULL"
			case "erased-missing-generation":
				change = "scope_erased_generation=NULL"
			case "erased-missing-primary-digest":
				change = "scope_erased_primary_digest=NULL"
			case "erased-zero-primary-digest":
				change = "scope_erased_primary_digest=decode(repeat('00',32),'hex')"
			case "erased-short-primary-digest":
				change = "scope_erased_primary_digest=decode('01','hex')"
			case "erased-foreign-primary-digest":
				change = "scope_erased_primary_digest=decode(repeat('fe',32),'hex')"
			case "erased-changed-factor-version":
				declared.FactorVersion++
			case "erased-changed-policy-version":
				declared.PolicyVersion++
				bound.PolicyVersion++
			case "erased-pending-journal":
				if _, err := tx.Exec(ctx, `UPDATE identity.commands SET state='pending',result_version=NULL,terminal_class=NULL,result=NULL,terminal_at=NULL WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(binding.TenantID), binding.OperationID, mustContinuationCommandBytes(string(binding.CommandID))); err != nil {
					t.Fatal("prepare uncommitted erased history", err)
				}
			case "erased-wrong-origin-generation":
				change = "origin_generation=2"
			case "erased-wrong-origin-fingerprint":
				change = "origin_fingerprint=decode(repeat('fe',32),'hex')"
			case "erased-other-child":
				declared.ID = "AgICAgICAgICAgICAgICAg"
			case "erased-other-user":
				declared.UserID = "other-user"
			case "erased-other-source":
				bound.AnonymousFlowID = "AgICAgICAgICAgICAgICAg"
			case "erased-other-scope-digest":
				declared.ScopeDigest[0] ^= 1
			case "erased-other-issued":
				declared.IssuedAt = declared.IssuedAt.Add(time.Second)
			case "erased-other-expires":
				declared.ExpiresAt = declared.ExpiresAt.Add(time.Second)
			}
			if change != "" {
				if _, err := tx.Exec(ctx, "UPDATE identity_mfa.continuations SET "+change+" WHERE tenant_id=$1 AND continuation_id=$2", string(binding.TenantID), string(plan.ID)); err != nil {
					t.Fatal("prepare changed erased history", err)
				}
			}
			before := snapshotHistoricalPasswordAssociation(t, ctx, tx, binding)
			err = VerifyHistoricalPasswordContinuation(ctx, tx, bound, declared, primaryDigest)
			if wantDenied {
				if !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("inconsistent erased historical association was not denied", err)
				}
			} else if err != nil {
				t.Fatal("original committed erased historical association was refused", err)
			}
			if after := snapshotHistoricalPasswordAssociation(t, ctx, tx, binding); after != before {
				t.Fatal("historical validation changed disposed continuation evidence")
			}
		})
	}
}

// Forward the production call unchanged, retaining its exact statement and Go
// binding types solely to measure that executed statement rather than a copy.
type historicalPasswordObservedTx struct {
	pgx.Tx
	sql   string
	args  []any
	calls int
}

func (tx *historicalPasswordObservedTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx.sql, tx.args = sql, append([]any(nil), args...)
	tx.calls++
	return tx.Tx.QueryRow(ctx, sql, args...)
}

func seedHistoricalPasswordAssociations(t *testing.T, ctx context.Context, conn *pgx.Conn, binding identity.CommandBinding, plan kernel.MFAContinuationPlan, original historicalPasswordRow) {
	t.Helper()
	// Foundation signup rows establish only native foreign-key targets. Their
	// absent execution metadata deliberately does not assert a signup outcome.
	if _, err := conn.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n=0 THEN 'tenant' ELSE 'tenant-'||n::text END,'user','suspended',1 FROM generate_series(0,8) n;
INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','other-user','suspended',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims;
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,17,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup' FROM identity.users;`); err != nil {
		t.Fatal("seed native historical identity partitions", err)
	}
	claims := make([][]any, 0, 6001)
	commands := make([][]any, 0, 6001)
	continuations := make([][]any, 0, 6001)
	appendAssociation := func(b identity.CommandBinding, p kernel.MFAContinuationPlan, row historicalPasswordRow) {
		raw := mustContinuationCommandBytes(string(b.CommandID))
		fingerprint := sha256.Sum256(append([]byte("synthetic-command:"), raw...))
		claims = append(claims, []any{raw, string(b.TenantID), b.OperationID, fingerprint[:], int64(1), []byte{1}})
		// The one-byte receipt is a schema-valid synthetic field, not a decoded
		// kernel receipt. This test never exercises journal caller admission.
		commands = append(commands, []any{raw, string(b.TenantID), b.OperationID, "committed", int64(1), int64(1), raw, p.ExpiresAt, p.IssuedAt, p.IssuedAt, p.ExpiresAt, int32(1), "committed", []byte{1}, p.ExpiresAt})
		continuations = append(continuations, []any{string(b.TenantID), row.child, row.user, row.source, raw, b.OperationID, fingerprint[:], int64(1), row.digest, row.wire, int16(mfa.Pending), int64(1), row.maximum, row.maximum, row.issued, row.expires})
	}
	appendAssociation(binding, plan, original)
	for n := uint64(1); n <= 6000; n++ {
		raw, child, flow := [16]byte{16}, [16]byte{32}, [16]byte{48}
		binary.BigEndian.PutUint64(raw[8:], n)
		binary.BigEndian.PutUint64(child[8:], n)
		binary.BigEndian.PutUint64(flow[8:], n)
		b := binding
		b.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))
		b.AnonymousFlowID = base64.RawURLEncoding.EncodeToString(flow[:])
		if n > 4800 {
			b.TenantID = identity.TenantID(fmt.Sprintf("tenant-%d", 1+(n%8)))
		}
		s, _ := continuationFixture(t).Bindings()
		s.ID, s.PrimaryProofID = mfa.ContinuationID(base64.RawURLEncoding.EncodeToString(child[:])), auth.ProofID(b.CommandID)
		s.TenantID, s.SourcePreAuthID, s.PrimaryProofExpiresAt = b.TenantID, identity.PreAuthTransactionID(b.AnonymousFlowID), s.ExpiresAt
		s.PrimaryProofDigest = sha256.Sum256(append([]byte("synthetic-primary:"), raw[:]...))
		c, err := mfa.NewPartialAuthContinuation(s)
		if err != nil {
			t.Fatal("construct canonical sibling scope", err)
		}
		digest, err := c.ScopeDigest()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := encodeContinuationScope(c)
		if err != nil {
			t.Fatal("encode canonical sibling scope", err)
		}
		p := plan
		p.ID, p.ScopeDigest = identity.CommandID(s.ID), digest
		row := historicalPasswordRow{child: string(s.ID), user: string(s.SubjectID), source: string(s.SourcePreAuthID), digest: digest[:], wire: wire, maximum: int32(s.MaxAttempts), issued: s.IssuedAt, expires: s.ExpiresAt}
		appendAssociation(b, p, row)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal("begin populated history seed", err)
	}
	defer tx.Rollback(context.Background())
	for _, batch := range []struct {
		table   pgx.Identifier
		columns []string
		rows    [][]any
	}{
		{pgx.Identifier{"identity", "identity_command_id_claims"}, []string{"command_id", "tenant_id", "purpose", "fingerprint", "fingerprint_key_version", "safe_fields"}, claims},
		{pgx.Identifier{"identity", "commands"}, []string{"command_id", "tenant_id", "purpose", "state", "generation", "attempt", "lease_owner", "lease_until", "heartbeat_at", "created_at", "updated_at", "result_version", "terminal_class", "result", "terminal_at"}, commands},
		{pgx.Identifier{"identity_mfa", "continuations"}, []string{"tenant_id", "continuation_id", "user_id", "source_preauth_id", "origin_command_id", "origin_purpose", "origin_fingerprint", "origin_generation", "scope_digest", "original_scope", "state", "version", "max_attempts", "attempts_remaining", "issued_at", "expires_at"}, continuations},
	} {
		if copied, err := tx.CopyFrom(ctx, batch.table, batch.columns, pgx.CopyFromRows(batch.rows)); err != nil || copied != int64(len(batch.rows)) {
			t.Fatal("seed populated native association rows", batch.table, copied, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit owned synthetic history fixture", err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE identity_mfa.continuations`); err != nil {
		t.Fatal("analyze populated native history", err)
	}
}

func snapshotHistoricalPasswordAssociation(t *testing.T, ctx context.Context, tx pgx.Tx, binding identity.CommandBinding) string {
	t.Helper()
	var snapshot string
	if err := tx.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(c) FROM identity_mfa.continuations c WHERE c.tenant_id=$1 AND c.origin_purpose=$2 AND c.origin_command_id=$3),
 (SELECT to_jsonb(j) FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose=$2 AND j.command_id=$3),
 (SELECT to_jsonb(f) FROM identity_mfa.factor_authorities f WHERE f.tenant_id=$1 AND f.user_id='user'))::text`, string(binding.TenantID), binding.OperationID, mustContinuationCommandBytes(string(binding.CommandID))).Scan(&snapshot); err != nil {
		t.Fatal("read independently owned history snapshot", err)
	}
	return snapshot
}

func proveHistoricalPasswordPointPlan(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args []any, selectedRows float64) {
	t.Helper()
	var encoded []byte
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&encoded); err != nil {
		t.Fatal("measure exact production history query", err)
	}
	type node struct {
		Kind       string  `json:"Node Type"`
		Relation   string  `json:"Relation Name"`
		Rows       float64 `json:"Actual Rows"`
		Loops      float64 `json:"Actual Loops"`
		Filtered   float64 `json:"Rows Removed by Filter"`
		JoinFilter float64 `json:"Rows Removed by Join Filter"`
		Hits       int     `json:"Shared Hit Blocks"`
		Reads      int     `json:"Shared Read Blocks"`
		Plans      []node  `json:"Plans"`
	}
	var explain []struct {
		Plan      node
		Planning  float64 `json:"Planning Time"`
		Execution float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(encoded, &explain); err != nil || len(explain) != 1 || explain[0].Plan.Rows != selectedRows {
		t.Fatal("unexpected exact-query plan output", err)
	}
	var inspect func(node)
	inspect = func(n node) {
		if n.Rows*n.Loops > 1 || n.Filtered*n.Loops > 1 || n.JoinFilter*n.Loops > 1 {
			t.Fatal("historical point query examined unrelated sibling rows", n.Kind, n.Relation, n.Rows, n.Loops, n.Filtered, n.JoinFilter)
		}
		if n.Kind == "Seq Scan" && (n.Relation == "continuations" || n.Relation == "commands" || n.Relation == "identity_command_id_claims") {
			t.Fatal("historical point query scanned the populated sibling relation", n.Relation)
		}
		for _, child := range n.Plans {
			inspect(child)
		}
	}
	inspect(explain[0].Plan)
	t.Logf("actual native query plan=%s; planning-ms=%g execution-ms=%g root-shared-hits=%d reads=%d; reported rows and filters are per-loop averages; measured bounds apply to this analyzed insert-only fixture", encoded, explain[0].Planning, explain[0].Execution, explain[0].Plan.Hits, explain[0].Plan.Reads)
}
