//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func ssoRecoveryStorageFixture(t *testing.T) session.SSORecoverySessionSpec {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	consume, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 11, 28, 12, 0, 0, 123456789, time.FixedZone("original", 3600))
	s := session.SSORecoverySessionSpec{
		TenantID: "recovery-tenant", OrganizationID: "recovery-organization", RecipientID: "recovery-recipient",
		SessionID: id, ConsumeCommandID: consume, PreAuthID: flow, CapabilityID: "grant-" + string(consume),
		Origin: "https://recovery.example.test", Audience: "recovery-console", PolicyVersion: math.MaxUint64 - 1,
		IssuedAt: issued, ExpiresAt: issued.Add(4 * time.Minute), PreAuthExpiresAt: issued.Add(5 * time.Minute), CapabilityExpiresAt: issued.Add(15 * time.Minute),
		Lookup: session.TokenDigest{KeyVersion: math.MaxUint32, Sum: sha256.Sum256([]byte(id))},
	}
	return ssoRecoveryStorageCSRF(t, s)
}

func ssoRecoveryStorageCSRF(t *testing.T, s session.SSORecoverySessionSpec) session.SSORecoverySessionSpec {
	t.Helper()
	var err error
	s.CSRF, err = session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: string(s.SessionID), SessionVersion: 1}, KeyVersion: 7, Digest: [32]byte{17}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ssoRecoveryStorageRecord(t *testing.T, spec session.SSORecoverySessionSpec) session.SSORecoverySession {
	t.Helper()
	record, err := session.NewSSORecoverySession(spec)
	if err != nil {
		t.Fatal("invalid recovery storage fixture", err)
	}
	return record
}

func assertSSORecoveryStorageProjection(t *testing.T, got session.SSORecoverySession, want session.SSORecoverySessionSpec) {
	t.Helper()
	s, err := got.Bindings()
	if err != nil {
		t.Fatal("missing original recovery projection", err)
	}
	csrf, err := s.CSRF.Bindings()
	expectedCSRF, wantErr := want.CSRF.Bindings()
	if err != nil || wantErr != nil || csrf != expectedCSRF {
		t.Fatal("stored recovery CSRF state changed")
	}
	if !s.IssuedAt.Equal(want.IssuedAt) || !s.ExpiresAt.Equal(want.ExpiresAt) || !s.PreAuthExpiresAt.Equal(want.PreAuthExpiresAt) || !s.CapabilityExpiresAt.Equal(want.CapabilityExpiresAt) {
		t.Fatal("stored recovery session renewed or rounded original timeline")
	}
	s.CSRF = want.CSRF
	s.IssuedAt, s.ExpiresAt, s.PreAuthExpiresAt, s.CapabilityExpiresAt = want.IssuedAt, want.ExpiresAt, want.PreAuthExpiresAt, want.CapabilityExpiresAt
	if s != want {
		t.Fatal("stored recovery scope, original command or digest changed")
	}
}

func installSSORecoveryStorage(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (SSORecoverySessionMigrationSource{Schema: "session_store", Version: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install opt-in recovery-only session table", err)
		}
	}
}

func TestSSORecoverySessionPostgresStorage(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	_, ordinary := anonymousSessionMappingFixture(t)
	ordinarySpec, _ := ordinary.Bindings()
	ordinarySpec.Lookup.KeyVersion = 1
	ordinary, err := session.NewSession(ordinarySpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(ordinarySpec.TenantID), string(ordinarySpec.UserID)); err != nil {
		t.Fatal(err)
	}
	insertUpgradeSessionFixture(t, ctx, pool, ordinary)
	before, _, err := encodeRecord(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	installSSORecoveryStorage(t, ctx, pool)
	repo, err := NewRepository(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := repo.Get(ctx, ordinarySpec.TenantID, ordinarySpec.SessionID)
	if err != nil {
		t.Fatal("ordinary record unavailable after additive migration", err)
	}
	after, _, err := encodeRecord(retained.Session)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("recovery migration changed ordinary session projection", err)
	}
	spec := ssoRecoveryStorageFixture(t)
	original := ssoRecoveryStorageRecord(t, spec)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, original); err != nil {
		t.Fatal("stage recovery session in borrowed transaction", err)
	}
	inside, err := ReadSSORecoverySession(ctx, tx, c, spec.TenantID, spec.SessionID)
	if err != nil {
		t.Fatal("read staged original recovery session", err)
	}
	assertSSORecoveryStorageProjection(t, inside, spec)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	loaded, err := ReadSSORecoverySession(ctx, pool.Raw(), c, spec.TenantID, spec.SessionID)
	if err != nil {
		t.Fatal("read durable original recovery session", err)
	}
	assertSSORecoveryStorageProjection(t, loaded, spec)
	if loaded.MatchesEnforcementDisable(spec.ExpiresAt, spec.TenantID, spec.OrganizationID, spec.RecipientID, spec.PolicyVersion, spec.Origin, spec.Audience) {
		t.Fatal("structural storage read renewed original exclusive expiry")
	}
	var forbidden identity.ForbiddenError
	if record, err := ReadSSORecoverySession(ctx, pool.Raw(), c, "other-tenant", spec.SessionID); !errors.As(err, &forbidden) || record != (session.SSORecoverySession{}) {
		t.Fatal("recovery lookup disclosed another tenant's record")
	}
	if _, err := repo.Get(ctx, spec.TenantID, string(spec.SessionID)); !errors.Is(err, ErrRecordAbsent) {
		t.Fatal("ordinary session ID reader exposed recovery authority")
	}
	if _, err := repo.Lookup(ctx, spec.TenantID, spec.Lookup); !errors.Is(err, ErrRecordAbsent) {
		t.Fatal("ordinary session digest reader exposed recovery authority")
	}
	t.Run("tenant-scoped immutable singleton custody", func(t *testing.T) {
		for _, key := range []string{"session", "consume", "capability", "preauth", "lookup", "exact"} {
			t.Run(key, func(t *testing.T) {
				changed := ssoRecoveryStorageFixture(t)
				switch key {
				case "session":
					changed.SessionID = spec.SessionID
				case "consume":
					changed.ConsumeCommandID = spec.ConsumeCommandID
				case "capability":
					changed.CapabilityID = spec.CapabilityID
				case "preauth":
					changed.PreAuthID = spec.PreAuthID
				case "lookup":
					changed.Lookup = spec.Lookup
				case "exact":
					changed = spec
				}
				changed.IssuedAt = changed.IssuedAt.Add(time.Minute)
				changed.ExpiresAt = changed.ExpiresAt.Add(time.Minute)
				changed.PreAuthExpiresAt = changed.PreAuthExpiresAt.Add(time.Minute)
				changed.CapabilityExpiresAt = changed.CapabilityExpiresAt.Add(time.Minute)
				changed = ssoRecoveryStorageCSRF(t, changed)
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, ssoRecoveryStorageRecord(t, changed)); !errors.As(err, &forbidden) {
					t.Fatal("duplicate recovery custody overwrote or renewed state", err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				unchanged, err := ReadSSORecoverySession(ctx, pool.Raw(), c, spec.TenantID, spec.SessionID)
				if err != nil {
					t.Fatal(err)
				}
				assertSSORecoveryStorageProjection(t, unchanged, spec)
			})
		}
		other := spec
		other.TenantID = "other-tenant"
		other = ssoRecoveryStorageCSRF(t, other)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, ssoRecoveryStorageRecord(t, other)); err != nil {
			t.Fatal("tenant-scoped unique keys incorrectly became global", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		loaded, err := ReadSSORecoverySession(ctx, pool.Raw(), c, other.TenantID, other.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		assertSSORecoveryStorageProjection(t, loaded, other)
	})
	t.Run("rollback keeps session absent", func(t *testing.T) {
		spec := ssoRecoveryStorageFixture(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := InsertSSORecoverySession(ctx, preAuthTestTx{tx}, c, ssoRecoveryStorageRecord(t, spec)); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSSORecoverySession(ctx, pool.Raw(), c, spec.TenantID, spec.SessionID); !errors.As(err, &forbidden) {
			t.Fatal("rolled-back recovery record became durable", err)
		}
	})
	t.Run("private canonical projection and physical columns agree", func(t *testing.T) {
		for _, change := range []string{
			`organization_id='changed-organization'`,
			`recipient_id='changed-recipient'`,
			`consume_command_id='BAQEBAQEBAQEBAQEBAQEBA'`,
			`preauth_id='BQUFBQUFBQUFBQUFBQUFBQ'`,
			`capability_id='changed-capability'`,
			`origin='https://changed.example.test'`,
			`audience='changed-audience'`,
			`policy_version=policy_version-1`,
			`issued_at='2026-11-28T11:00:00.123456788Z'`,
			`expires_at='2026-11-28T11:04:00.123456788Z'`,
			`preauth_expires_at='2026-11-28T11:05:00.123456788Z'`,
			`capability_expires_at='2026-11-28T11:15:00.123456788Z'`,
			`digest_version=digest_version-1`,
			`digest=decode(repeat('11',32),'hex')`,
		} {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET `+change+` WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), string(spec.SessionID)); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("column corruption fixture failed", err)
			}
			var unavailable identity.UnavailableError
			if record, err := ReadSSORecoverySession(ctx, tx, c, spec.TenantID, spec.SessionID); !errors.As(err, &unavailable) || record != (session.SSORecoverySession{}) {
				_ = tx.Rollback(ctx)
				t.Fatal("mismatched recovery column accepted")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		var payload []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), string(spec.SessionID)).Scan(&payload); err != nil {
			t.Fatal(err)
		}
		for _, corrupt := range [][]byte{
			append(bytes.Clone(payload), ' '),
			bytes.Replace(payload, []byte(`"Schema":1`), []byte(`"Schema":2`), 1),
			bytes.Replace(payload, []byte(`"TenantID":"recovery-tenant"`), []byte(`"TenantID":"changed-tenant"`), 1),
			bytes.Replace(payload, []byte(`"Digest":[17,0`), []byte(`"Digest":[17,null`), 1),
			bytes.Replace(payload, []byte(`"Audience":"recovery-console"`), []byte(`"Audience":"changed-console"`), 1),
		} {
			if bytes.Equal(corrupt, payload) {
				t.Fatal("canonical corruption fixture left bytes unchanged")
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `UPDATE session_store.sso_recovery_sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), string(spec.SessionID), corrupt); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			var unavailable identity.UnavailableError
			if record, err := ReadSSORecoverySession(ctx, tx, c, spec.TenantID, spec.SessionID); !errors.As(err, &unavailable) || record != (session.SSORecoverySession{}) {
				_ = tx.Rollback(ctx)
				t.Fatal("noncanonical or retargeted recovery bytes accepted")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestSSORecoverySessionMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []SSORecoverySessionMigrationSource{{}, {Schema: "public", Version: 1}, {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1}} {
		var invalid identity.InvalidInputError
		if _, err := source.Load(context.Background()); !errors.As(err, &invalid) {
			t.Fatal("invalid recovery migration allocation accepted", err)
		}
	}
	source := SSORecoverySessionMigrationSource{Schema: "session_store", Version: 25}
	if _, err := source.Load(nil); err == nil {
		t.Fatal("nil migration context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("migration lost caller cancellation", err)
	}
}

// Capture the real helper statement and native bindings without changing its
// borrowed transaction or adding a second production query implementation.
type ssoRecoveryStorageTrace struct {
	preAuthTestTx
	sql   string
	args  []any
	calls int
}

func (q *ssoRecoveryStorageTrace) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.sql, q.args = sql, append([]any(nil), args...)
	q.calls++
	return q.Tx.Query(ctx, sql, args...)
}

func (q *ssoRecoveryStorageTrace) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	q.sql, q.args = sql, append([]any(nil), args...)
	q.calls++
	return q.preAuthTestTx.Exec(ctx, sql, args...)
}

func TestSSORecoverySessionPointQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installSSORecoveryStorage(t, ctx, pool)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	base := ssoRecoveryStorageFixture(t)
	base.TenantID = "query-dense"
	base = ssoRecoveryStorageCSRF(t, base)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	trace := &ssoRecoveryStorageTrace{preAuthTestTx: preAuthTestTx{tx}}
	if err := InsertSSORecoverySession(ctx, trace, c, ssoRecoveryStorageRecord(t, base)); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	batch := &pgx.Batch{}
	for i := 0; i < 20000; i++ {
		s := base
		if i >= 19800 {
			s.TenantID = "query-sparse"
		}
		if i >= 19900 {
			s.TenantID = "query-other"
		}
		digest := sha256.Sum256([]byte(fmt.Sprintf("recovery-storage-%d", i)))
		id := base64.RawURLEncoding.EncodeToString(digest[:16])
		s.SessionID, s.ConsumeCommandID, s.PreAuthID = identity.CommandID(id), identity.CommandID(id), identity.PreAuthTransactionID(id)
		s.CapabilityID, s.Lookup.Sum = "query-grant-"+id, digest
		s = ssoRecoveryStorageCSRF(t, s)
		payload, err := encodeSSORecoverySession(ssoRecoveryStorageRecord(t, s))
		if err != nil {
			t.Fatal(err)
		}
		batch.Queue(trace.sql, string(s.TenantID), string(s.SessionID), s.OrganizationID, string(s.RecipientID), string(s.ConsumeCommandID), string(s.PreAuthID), s.CapabilityID, s.Origin, s.Audience, fmt.Sprint(s.PolicyVersion), s.IssuedAt.UTC().Format(storedTimeLayout), s.ExpiresAt.UTC().Format(storedTimeLayout), s.PreAuthExpiresAt.UTC().Format(storedTimeLayout), s.CapabilityExpiresAt.UTC().Format(storedTimeLayout), int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], payload)
	}
	results := pool.Raw().SendBatch(ctx, batch)
	for i := 0; i < 20000; i++ {
		if tag, err := results.Exec(); err != nil || tag.RowsAffected() != 1 {
			_ = results.Close()
			t.Fatal("seed bounded canonical recovery-session corpus", err)
		}
	}
	if err := results.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.sso_recovery_sessions`); err != nil {
		t.Fatal(err)
	}
	var engine, columnsSQL, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='session_store' AND table_name='sso_recovery_sessions'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='sso_recovery_sessions')`).Scan(&engine, &columnsSQL, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s; canonical rows=20000; tenant distribution=19800/100/100; columns=%s; indexes=%s", engine, columnsSQL, indexes)
	t.Log("new one-statement helpers have no predecessor; native pgx bindings, warm serial samples exclude acquisition/commit and corpus setup; no cold-cache, concurrent-load, production or complete protected-operation claim")
	for _, mode := range []string{"read-dense", "read-sparse", "read-missing-id", "read-missing-tenant", "insert-new", "insert-duplicate"} {
		t.Run(mode, func(t *testing.T) {
			s := base
			insert := mode == "insert-new" || mode == "insert-duplicate"
			found := mode != "read-missing-id" && mode != "read-missing-tenant"
			if mode == "read-sparse" {
				s.TenantID = "query-sparse"
			}
			if mode == "insert-duplicate" || !insert && mode != "read-missing-id" && mode != "read-missing-tenant" {
				if err := pool.Raw().QueryRow(ctx, `SELECT session_id FROM session_store.sso_recovery_sessions WHERE tenant_id=$1 ORDER BY session_id LIMIT 1`, string(s.TenantID)).Scan(&s.SessionID); err != nil {
					t.Fatal(err)
				}
				loaded, err := ReadSSORecoverySession(ctx, pool.Raw(), c, s.TenantID, s.SessionID)
				if err != nil {
					t.Fatal(err)
				}
				s, _ = loaded.Bindings()
			}
			if mode == "read-missing-tenant" {
				s.TenantID = "query-absent"
			}
			for sample := 0; sample < 4; sample++ {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				trace := &ssoRecoveryStorageTrace{preAuthTestTx: preAuthTestTx{tx}}
				started := time.Now()
				if insert {
					err = InsertSSORecoverySession(ctx, trace, c, ssoRecoveryStorageRecord(t, s))
				} else {
					_, err = ReadSSORecoverySession(ctx, trace, c, s.TenantID, s.SessionID)
				}
				elapsed := time.Since(started)
				wantSuccess := found && mode != "insert-duplicate"
				var forbidden identity.ForbiddenError
				if trace.calls != 1 || wantSuccess && err != nil || !wantSuccess && !errors.As(err, &forbidden) {
					_ = tx.Rollback(ctx)
					t.Fatal("actual one-statement helper returned wrong point result", err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				tx, err = pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var planJSON []byte
				err = tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+trace.sql, trace.args...).Scan(&planJSON)
				rollbackErr := tx.Rollback(ctx)
				if err != nil || rollbackErr != nil {
					t.Fatal("measure exact captured recovery statement", err, rollbackErr)
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					ExecutionTime float64 `json:"Execution Time"`
				}
				if json.Unmarshal(planJSON, &plans) != nil || len(plans) != 1 {
					t.Fatal("invalid measured recovery query plan")
				}
				if !insert {
					inspectAdminRevokeAllQueryPlan(t, plans[0].Plan, "sso_recovery_sessions", 1)
				}
				if sample == 0 {
					types := make([]string, len(trace.args))
					for i, arg := range trace.args {
						types[i] = fmt.Sprintf("%T", arg)
					}
					t.Logf("actual SQL=%s; native binding types=%v", trace.sql, types)
				} else {
					t.Logf("sample=%d helper=%s server_ms=%g exact_plan=%s", sample, elapsed, plans[0].ExecutionTime, planJSON)
				}
			}
		})
	}
}
