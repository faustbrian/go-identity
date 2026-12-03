//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func lastLoginMethodPreferenceApply(t *testing.T, ctx context.Context, pool *database.Pool, sources ...migrations.Source) error {
	t.Helper()
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		return err
	}
	var history fixtureSource
	for _, source := range sources {
		steps, err := source.Load(ctx)
		if err != nil {
			return err
		}
		history = append(history, steps...)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		return err
	}
	_, err = runner.Up(ctx)
	return err
}

func lastLoginMethodPreferenceDatabase(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	if err := lastLoginMethodPreferenceApply(t, ctx, pool,
		LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161},
		LastLoginMethodPreferenceMigrationSource{Schema: "session_store", Version: 163}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('preference-tenant','preference-user','active',1),('other-tenant','preference-user','active',1),
 ('preference-tenant','other-user','active',1)`); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

func lastLoginMethodPreferenceExec(ctx context.Context, tx pgx.Tx, query string, args ...any) (int64, error) {
	rows, err := ssoRecoveryUseWorkTextQuery(ctx, tx, query, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.CommandTag().RowsAffected(), rows.Err()
}

func lastLoginMethodPreferenceCommit(t *testing.T, ctx context.Context, pool *database.Pool, want int64, query string, args ...any) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if affected, err := lastLoginMethodPreferenceExec(ctx, tx, query, args...); err != nil || affected != want {
		t.Fatalf("preference effect affected=%d want=%d: %v", affected, want, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

type lastLoginMethodPreferenceState struct {
	notice, consented, method, observed, expires, cleared string
}

func lastLoginMethodPreferenceRead(t *testing.T, ctx context.Context, pool *database.Pool, tenant, user, namespace string) (lastLoginMethodPreferenceState, bool) {
	t.Helper()
	var state lastLoginMethodPreferenceState
	err := pool.Raw().QueryRow(ctx, `SELECT notice_version,consented_at,COALESCE(method,''),COALESCE(observed_at,''),COALESCE(expires_at,''),COALESCE(cleared_at,'')
 FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, tenant, user, namespace).
		Scan(&state.notice, &state.consented, &state.method, &state.observed, &state.expires, &state.cleared)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return state, true
}

func TestLastLoginMethodPreferenceConsentClearAndWithdrawal(t *testing.T) {
	ctx, pool := lastLoginMethodPreferenceDatabase(t)
	const consented = "2026-01-01T10:00:00.000000123Z"
	const observed = "2026-01-01T11:00:00.000000321Z"
	const cleared = "2026-01-01T12:00:00.000000456Z"
	const later = "2026-01-01T13:00:00.000000789Z"
	const expires = "2026-01-02T11:00:00.000000321Z"
	const schema = `"session_store"`
	scope := []any{"preference-tenant", "preference-user", "display", "notice-v1"}
	for _, neighbor := range [][3]string{
		{"other-tenant", "preference-user", "display"},
		{"preference-tenant", "other-user", "display"},
		{"preference-tenant", "preference-user", "other-display"},
	} {
		lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodOptInSQL(schema), neighbor[0], neighbor[1], neighbor[2], "neighbor-notice", consented)
	}
	optIn := func(now string, want int64) {
		t.Helper()
		lastLoginMethodPreferenceCommit(t, ctx, pool, want, lastLoginMethodOptInSQL(schema), append(append([]any{}, scope...), now)...)
	}
	read := func() lastLoginMethodPreferenceState {
		t.Helper()
		got, found := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display")
		if !found {
			t.Fatal("explicit preference disappeared")
		}
		return got
	}
	optIn(consented, 1)
	if got := read(); got != (lastLoginMethodPreferenceState{notice: "notice-v1", consented: consented}) {
		t.Fatal("consent manufactured method history", got)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodRecordSQL(schema), append(append([]any{}, scope...), "password", observed, expires)...)
	before := read()
	optIn(later, 0)
	if got := read(); got != before {
		t.Fatal("repeated exact consent renewed consent or discarded history", got)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), cleared)...)
	wantClear := lastLoginMethodPreferenceState{notice: "notice-v1", consented: consented, cleared: cleared}
	if got := read(); got != wantClear {
		t.Fatal("clear did not preserve original consent or remove the observation", got)
	}
	optIn(later, 0)
	if got := read(); got != wantClear {
		t.Fatal("repeated consent removed the clear fence", got)
	}
	for _, now := range []string{consented, cleared, "2026-01-01T09:00:00.000000000Z"} {
		lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), now)...)
		if got := read(); got != wantClear {
			t.Fatal("clear regressed its watermark or rewrote consent", now, got)
		}
	}
	for _, proof := range []string{observed, cleared} {
		lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodRecordSQL(schema), append(append([]any{}, scope...), "password", proof, expires)...)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodRecordSQL(schema), append(append([]any{}, scope...), "oidc:custom-provider.v1", later, expires)...)
	wantFresh := lastLoginMethodPreferenceState{notice: "notice-v1", consented: consented, method: "oidc:custom-provider.v1", observed: later, expires: expires, cleared: cleared}
	if got := read(); got != wantFresh {
		t.Fatal("fresh proof changed consent, expiry or clear history", got)
	}
	const delayedClear = "2026-01-01T12:30:00.000000000Z"
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), delayedClear)...)
	wantFresh.cleared = delayedClear
	if got := read(); got != wantFresh {
		t.Fatal("delayed clear erased a newer proof", got)
	}
	for _, foreign := range [][]any{
		{"other-tenant", "preference-user", "display", "notice-v1"},
		{"preference-tenant", "other-user", "display", "notice-v1"},
		{"preference-tenant", "preference-user", "other-display", "notice-v1"},
		{"preference-tenant", "preference-user", "display", "notice-v2"},
	} {
		lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodWithdrawSQL(schema), foreign...)
		lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodClearSQL(schema), append(foreign, later)...)
	}
	if got := read(); got != wantFresh {
		t.Fatal("mismatched scope changed preference", got)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodOptInSQL(schema), "preference-tenant", "preference-user", "display", "notice-v2", later)
	if got := read(); got != (lastLoginMethodPreferenceState{notice: "notice-v2", consented: later}) {
		t.Fatal("explicit new notice retained old consent, history or cutoff", got)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodOptInSQL(schema), append(append([]any{}, scope...), consented)...)
	lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodWithdrawSQL(schema), scope...)
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodWithdrawSQL(schema), "preference-tenant", "preference-user", "display", "notice-v2")
	lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodWithdrawSQL(schema), "preference-tenant", "preference-user", "display", "notice-v2")
	lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodRecordSQL(schema), "preference-tenant", "preference-user", "display", "notice-v2", "password", "2026-01-01T14:00:00.000000000Z", expires)
	lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodClearSQL(schema), "preference-tenant", "preference-user", "display", "notice-v2", later)
	if _, found := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display"); found {
		t.Fatal("withdrawn preference was recreated by signin")
	}
	for _, neighbor := range [][3]string{
		{"other-tenant", "preference-user", "display"},
		{"preference-tenant", "other-user", "display"},
		{"preference-tenant", "preference-user", "other-display"},
	} {
		got, found := lastLoginMethodPreferenceRead(t, ctx, pool, neighbor[0], neighbor[1], neighbor[2])
		if !found || got != (lastLoginMethodPreferenceState{notice: "neighbor-notice", consented: consented}) {
			t.Fatal("preference effect changed a neighboring tenant, user or namespace", neighbor, got)
		}
	}
}

func TestLastLoginMethodPreferenceClearConsentOnlyAndRollback(t *testing.T) {
	ctx, pool := lastLoginMethodPreferenceDatabase(t)
	const consented = "2026-01-01T10:00:00.000000123Z"
	const cleared = "2026-01-01T12:00:00.000000456Z"
	const schema = `"session_store"`
	scope := []any{"preference-tenant", "preference-user", "display", "notice-v1"}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodOptInSQL(schema), append(append([]any{}, scope...), consented)...)
	before, _ := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display")
	lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), "2026-01-01T09:00:00.000000000Z")...)
	if got, _ := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display"); got != before {
		t.Fatal("clear older than original consent created a cutoff", got)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if affected, err := lastLoginMethodPreferenceExec(ctx, tx, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), cleared)...); err != nil || affected != 1 {
		t.Fatal("consent-only clear was not staged", affected, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display"); got != before {
		t.Fatal("rollback retained clear state", got)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), cleared)...)
	for _, instant := range []string{consented, "2026-01-01T11:00:00.000000000Z", cleared} {
		lastLoginMethodPreferenceCommit(t, ctx, pool, 0, lastLoginMethodRecordSQL(schema), append(append([]any{}, scope...), "password", instant, "2026-01-02T12:00:00.000000456Z")...)
	}
	want := lastLoginMethodPreferenceState{notice: "notice-v1", consented: consented, cleared: cleared}
	if got, _ := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display"); got != want {
		t.Fatal("consent-only clear allowed an in-flight proof to repopulate history", got)
	}
	for _, query := range []string{lastLoginMethodWithdrawSQL(schema), lastLoginMethodOptInSQL(schema)} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		args := scope
		if query == lastLoginMethodOptInSQL(schema) {
			args = []any{"preference-tenant", "preference-user", "display", "notice-v2", cleared}
		}
		_, effectErr := lastLoginMethodPreferenceExec(ctx, tx, query, args...)
		rollbackErr := tx.Rollback(ctx)
		if effectErr != nil || rollbackErr != nil {
			t.Fatal("preference rollback", effectErr, rollbackErr)
		}
		if got, _ := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display"); got != want {
			t.Fatal("rolled back withdrawal/new notice changed durable state", got)
		}
	}
}

func TestLastLoginMethodPreferenceClearSerializesPublishedWriter(t *testing.T) {
	for _, proof := range []struct {
		name, at string
		written  int64
	}{
		{"older", "2026-01-01T11:00:00.000000000Z", 0},
		{"at-cutoff", "2026-01-01T12:00:00.000000000Z", 0},
		{"fresh", "2026-01-01T13:00:00.000000000Z", 1},
	} {
		t.Run(proof.name, func(t *testing.T) {
			ctx, pool := lastLoginMethodPreferenceDatabase(t)
			const schema = `"session_store"`
			scope := []any{"preference-tenant", "preference-user", "display", "notice-v1"}
			lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodOptInSQL(schema), append(append([]any{}, scope...), "2026-01-01T10:00:00.000000000Z")...)
			clearTx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer clearTx.Rollback(ctx)
			if affected, err := lastLoginMethodPreferenceExec(ctx, clearTx, lastLoginMethodClearSQL(schema), append(append([]any{}, scope...), "2026-01-01T12:00:00.000000000Z")...); err != nil || affected != 1 {
				t.Fatal("stage concurrent clear", affected, err)
			}
			writerCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			writerTx, err := pool.Raw().Begin(writerCtx)
			if err != nil {
				t.Fatal(err)
			}
			type result struct {
				affected int64
				err      error
			}
			done := make(chan result, 1)
			go func() {
				affected, err := lastLoginMethodPreferenceExec(writerCtx, writerTx, lastLoginMethodRecordSQL(schema), append(append([]any{}, scope...), "password", proof.at, "2026-01-02T13:00:00.000000000Z")...)
				if err == nil {
					err = writerTx.Commit(writerCtx)
				} else {
					_ = writerTx.Rollback(writerCtx)
				}
				done <- result{affected, err}
			}()
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			blocked := false
			for !blocked {
				if err := pool.Raw().QueryRow(writerCtx, `SELECT $1::integer=ANY(pg_catalog.pg_blocking_pids($2::integer))`, clearTx.Conn().PgConn().PID(), writerTx.Conn().PgConn().PID()).Scan(&blocked); err != nil {
					_ = clearTx.Rollback(ctx)
					cancel()
					<-done
					t.Fatal("observe writer waiting for the actual clear row lock", err)
				}
				if !blocked {
					select {
					case got := <-done:
						t.Fatal("writer completed before the clear released its row", got)
					case <-ticker.C:
					}
				}
			}
			commitErr := clearTx.Commit(ctx)
			if commitErr != nil {
				cancel()
			}
			got := <-done
			if commitErr != nil || got.err != nil || got.affected != proof.written {
				t.Fatal("writer did not observe committed clear fence", commitErr, got.affected, got.err)
			}
			state, _ := lastLoginMethodPreferenceRead(t, ctx, pool, "preference-tenant", "preference-user", "display")
			wantObserved := ""
			if proof.written == 1 {
				wantObserved = proof.at
			}
			if state.observed != wantObserved || state.consented != "2026-01-01T10:00:00.000000000Z" || state.cleared != "2026-01-01T12:00:00.000000000Z" {
				t.Fatal("concurrent writer changed clear/consent or retained stale history", state)
			}
		})
	}
}

func TestLastLoginMethodPreferenceMigrationPreservesLiveRows(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	predecessor := LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}
	if err := lastLoginMethodPreferenceApply(t, ctx, pool, predecessor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('preference-tenant','preference-user','active',1);
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at,method,observed_at,expires_at)
 VALUES('preference-tenant','preference-user','display','notice-v1','2026-01-01T10:00:00.000000000Z',
 'password','2026-01-01T11:00:00.000000000Z','2026-01-02T11:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(m)::text FROM session_store.last_login_methods m`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	var beforeHeap, afterHeap uint32
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.pg_relation_filenode('session_store.last_login_methods'::regclass)`).Scan(&beforeHeap); err != nil {
		t.Fatal(err)
	}
	source := LastLoginMethodPreferenceMigrationSource{Schema: "session_store", Version: 163}
	for range 2 {
		if err := lastLoginMethodPreferenceApply(t, ctx, pool, predecessor, source); err != nil {
			t.Fatal("apply/replay optional preference migration", err)
		}
	}
	var after string
	var noCutoff bool
	if err := pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(m)-'cleared_at')::text,cleared_at IS NULL FROM session_store.last_login_methods m`).Scan(&after, &noCutoff); err != nil || after != before || !noCutoff {
		t.Fatal("migration changed live consent or history", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.pg_relation_filenode('session_store.last_login_methods'::regclass)`).Scan(&afterHeap); err != nil || afterHeap != beforeHeap {
		t.Fatal("adding the clear watermark rewrote the populated tracking heap", beforeHeap, afterHeap, err)
	}
	lastLoginMethodPreferenceCommit(t, ctx, pool, 1, lastLoginMethodRecordSQL(`"session_store"`), "preference-tenant", "preference-user", "display", "notice-v1", "password", "2026-01-01T12:00:00.000000000Z", "2026-01-02T12:00:00.000000000Z")
	var invoker, hardened bool
	if err := pool.Raw().QueryRow(ctx, `SELECT NOT p.prosecdef,p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
 FROM pg_catalog.pg_proc p WHERE p.oid='session_store.fence_last_login_method_observation()'::regprocedure`).Scan(&invoker, &hardened); err != nil || !invoker || !hardened {
		t.Fatal("rolling fence escalates privileges or inherits caller search path", err)
	}
}

func TestLastLoginMethodPreferenceMigrationRequiresValidatedStorage(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lastLoginMethodPreferenceApply(t, ctx, pool, fixtureSource(history[:1])); err != nil {
		t.Fatal(err)
	}
	source := LastLoginMethodPreferenceMigrationSource{Schema: "session_store", Version: 163}
	if err := lastLoginMethodPreferenceApply(t, ctx, pool, fixtureSource(history[:1]), source); err == nil {
		t.Fatal("preference migration accepted unvalidated tracking storage")
	}
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid='session_store.last_login_methods'::regclass AND attname='cleared_at' AND NOT attisdropped)`).Scan(&installed); err != nil || installed {
		t.Fatal("failed predecessor check left a partial migration", err)
	}
	if err := lastLoginMethodPreferenceApply(t, ctx, pool, fixtureSource(history), source); err != nil {
		t.Fatal("validated predecessor was not accepted", err)
	}
}

func TestLastLoginMethodPreferenceSourceValidation(t *testing.T) {
	for _, source := range []LastLoginMethodPreferenceMigrationSource{
		{}, {Schema: "session_store"}, {Schema: "identity", Version: 163},
		{Schema: "public", Version: 163}, {Schema: "pg_internal", Version: 163},
		{Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		var invalid identity.InvalidInputError
		if history, err := source.Load(t.Context()); !errors.As(err, &invalid) || len(history) != 0 {
			t.Fatal("invalid preference allocation/schema accepted", err)
		}
	}
	source := LastLoginMethodPreferenceMigrationSource{Schema: "session_store", Version: 163}
	var invalid identity.InvalidInputError
	if _, err := source.Load(nil); !errors.As(err, &invalid) {
		t.Fatal("nil context accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration accepted", err)
	}
}

func TestLastLoginMethodPreferenceRollingClearFence(t *testing.T) {
	ctx, pool := lastLoginMethodPreferenceDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at,cleared_at)
 VALUES('preference-tenant','preference-user','display','notice-v1',
 '2026-01-01T10:00:00.000000000Z','2026-01-01T12:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	args := []any{"preference-tenant", "preference-user", "display", "notice-v1", "password", "2026-01-01T11:00:00.000000000Z", "2026-01-02T11:00:00.000000000Z"}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	rows, err := ssoRecoveryUseWorkTextQuery(ctx, tx, lastLoginMethodRecordSQL(`"session_store"`), args...)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := rows.CommandTag().RowsAffected(); got != 0 {
		t.Fatalf("published writer restored a proof older than the clear watermark: affected=%d", got)
	}
}

func TestLastLoginMethodPreferencePointQueriesAtScale(t *testing.T) {
	ctx, pool := lastLoginMethodPreferenceDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `WITH subjects AS (
 SELECT CASE WHEN g<=11800 THEN 'plan-dense' ELSE 'plan-sparse' END AS tenant,
 'preference-user-'||g::text AS subject FROM generate_series(1,12000) g
), parents AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,subject,'active',1 FROM subjects RETURNING tenant_id,user_id
)
INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,'display','notice-v1','2026-01-01T10:00:00.000000000Z'
 FROM parents WHERE right(user_id,1) NOT IN ('0','5');
ANALYZE session_store.last_login_methods`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := pool.Raw().QueryRow(ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name, query string
		timestamp   bool
	}{
		{"opt-in", lastLoginMethodOptInSQL(`"session_store"`), true},
		{"withdraw", lastLoginMethodWithdrawSQL(`"session_store"`), false},
		{"clear", lastLoginMethodClearSQL(`"session_store"`), true},
	} {
		for _, scope := range []struct{ name, tenant, user, notice string }{
			{"dense", "plan-dense", "preference-user-1", "notice-v1"},
			{"sparse", "plan-sparse", "preference-user-11901", "notice-v1"},
			{"no-consent", "plan-dense", "preference-user-5", "notice-v1"},
			{"new-notice", "plan-dense", "preference-user-1", "notice-v2"},
		} {
			t.Run(operation.name+"/"+scope.name, func(t *testing.T) {
				args := []any{scope.tenant, scope.user, "display", scope.notice}
				if operation.timestamp {
					args = append(args, "2026-01-01T12:00:00.000000123Z")
				}
				var blocks, maxServer float64
				var slowest time.Duration
				for range 3 {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := ssoRecoveryUseWorkTextQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+operation.query, args...)
					var raw []byte
					if err == nil {
						err = readSessionAdmission(rows, &raw)
						rows.Close()
					}
					slowest = max(slowest, time.Since(started))
					if rollbackErr := tx.Rollback(ctx); err != nil || rollbackErr != nil {
						t.Fatal("measure exact Work-text preference query", err, rollbackErr)
					}
					var plans []struct {
						Plan struct {
							adminRevokePairQueryPlan
							Arbiters []string `json:"Conflict Arbiter Indexes"`
						}
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
						t.Fatal("invalid preference query plan", err)
					}
					root := plans[0].Plan.adminRevokePairQueryPlan
					if operation.name == "opt-in" {
						if len(plans[0].Plan.Arbiters) != 1 || plans[0].Plan.Arbiters[0] != "last_login_methods_pkey" {
							t.Fatal("opt-in did not arbitrate its exact scoped primary key", plans[0].Plan.Arbiters)
						}
					} else {
						inspectAdminRevokeAllQueryPlan(t, root, "last_login_methods", 1)
						if len(root.Plans) != 1 || root.Plans[0].Index != "last_login_methods_pkey" || !strings.Contains(root.Plans[0].IndexCondition, "namespace") || !strings.Contains(root.Plans[0].IndexCondition, "user_id") {
							t.Fatal("preference effect did not use tenant/user/namespace point lookup", root.Plans)
						}
					}
					blocks = max(blocks, root.SharedHitBlocks+root.SharedReadBlocks)
					maxServer = max(maxServer, plans[0].ExecutionTime)
				}
				t.Logf("PostgreSQL=%s observations=9600 parents=12000 samples=3 native text OID25 binary binds max shared blocks=%g max server=%.3fms max explain round trip=%s", engine, blocks, maxServer, slowest)
			})
		}
	}
}
