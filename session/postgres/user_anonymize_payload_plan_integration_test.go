//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionPayloadQueriesAtScale(t *testing.T) {
	ctx, pool, repo := anonymizedSessionPayloadDatabase(t)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	_, record := anonymousSessionMappingFixture(t)
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('plan-a','dense','active',1),('plan-a','sparse','active',1),('plan-b','dense','active',1);
 INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES
 ('plan-a','family-dense','dense',1,'active','2020-01-02T03:04:05.000000000Z'),
 ('plan-a','family-sparse','sparse',1,'active','2020-01-02T03:04:05.000000000Z'),
 ('plan-b','family-dense','dense',1,'active','2020-01-02T03:04:05.000000000Z');`
	if _, err := conn.Exec(ctx, cohort); err != nil {
		t.Fatal("seed scoped session owners", err)
	}
	const sessions = `INSERT INTO session_store.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 SELECT tenant_id,'plan-'||user_id||'-'||lpad(n::text,6,'0'),user_id,'family-'||user_id,1,1,
 CASE WHEN n%2=0 THEN 'revoked' ELSE 'active' END,1,
 sha256(convert_to(tenant_id||':'||user_id||':'||n::text,'UTF8')),'2099-01-02T03:04:05.000000000Z',
 $1::jsonb||jsonb_build_object('TenantID',tenant_id,'SessionID','plan-'||user_id||'-'||lpad(n::text,6,'0'),
 'UserID',user_id,'FamilyID','family-'||user_id,'Version',1,'FamilyVersion',1)
 FROM (VALUES ('plan-a','dense',19000),('plan-a','sparse',3),('plan-b','dense',1000)) owners(tenant_id,user_id,cardinality)
 CROSS JOIN LATERAL generate_series(1,cardinality) n`
	if _, err := conn.Exec(ctx, sessions, pgx.QueryExecModeExec, string(payload)); err != nil {
		t.Fatal("seed native-width skewed session payloads and digest claims", err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE session_store.sessions; ANALYZE session_store.token_claims`); err != nil {
		t.Fatal(err)
	}
	candidateSQL := anonymizedSessionPayloadCandidatesSQL(repo.schema)
	deleteSQL := anonymizedSessionPayloadDeleteSQL(repo.schema, true)
	linkDeleteSQL := anonymizedSessionPayloadTransferDeleteSQL(repo.schema)
	claimSQL := anonymizedSessionPayloadClaimsSQL(repo.schema)
	remainingSQL := anonymizedSessionPayloadRemainingSQL(repo.schema)
	for _, query := range []string{anonymizedSessionPayloadTransferInstalledSQL, candidateSQL, deleteSQL, linkDeleteSQL, claimSQL, remainingSQL} {
		statement, err := conn.Conn().Prepare(ctx, "", query)
		if err != nil {
			t.Fatal("describe exact session sweep statement", err)
		}
		t.Logf("SQL=%s; native parameter OIDs=%v", query, statement.ParamOIDs)
	}
	for _, partition := range []struct {
		name, tenant, user string
		limit, removed     int
		pending            bool
	}{
		{"dense-at-cap", "plan-a", "dense", 32, 32, true},
		{"sparse-at-cap", "plan-a", "sparse", 3, 3, false},
		{"same-subject-other-tenant", "plan-b", "dense", 1, 1, true},
		{"absent", "plan-a", "absent", 32, 0, false},
	} {
		t.Run(partition.name, func(t *testing.T) {
			args := []any{partition.tenant, partition.user, int32(partition.limit)}
			for sample := range 4 {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				removed, remaining, sweepErr := repo.pruneAnonymizedSessionPayloads(ctx, tx, identity.TenantID(partition.tenant), identity.UserID(partition.user), partition.limit)
				elapsed := time.Since(started)
				rollback := rollbackSessionPlanSample(tx)
				if sweepErr != nil || rollback != nil || removed != partition.removed || remaining != partition.pending {
					t.Fatal("native sweep result changed under populated histories", removed, remaining, sweepErr, rollback)
				}
				if sample != 0 {
					t.Logf("warm native sweep %d: %s (%d removed)", sample, elapsed, removed)
				}
			}
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackSessionPlanSample(tx) }()
			assertSessionSweepPlan(t, ctx, tx, candidateSQL, args, "session_owner_order")
			rows, err := tx.Query(ctx, candidateSQL, args...)
			if err != nil {
				t.Fatal("read ordered bounded candidates", err)
			}
			selected, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(selected) != partition.removed {
				t.Fatal("plan fixture selection differs from the native sweep", len(selected), partition.removed, err)
			}
			if len(selected) != 0 {
				assertSessionSweepPlan(t, ctx, tx, deleteSQL, []any{partition.tenant, partition.user, selected}, "session_owner_order|sessions_pkey")
			}
			assertSessionSweepPlan(t, ctx, tx, remainingSQL, args[:2], "session_owner_order")
			if partition.removed > 0 {
				var ids []string
				var versions []int64
				var digests [][]byte
				err := tx.QueryRow(ctx, `SELECT array_agg(session_id),array_agg(digest_version),array_agg(digest)
 FROM session_store.token_claims WHERE tenant_id=$1 AND retired`, partition.tenant).Scan(&ids, &versions, &digests)
				if err != nil || len(ids) != partition.removed {
					t.Fatal("read only selected synthetic retired digest claims", len(ids), err)
				}
				assertSessionSweepPlan(t, ctx, tx, claimSQL, []any{partition.tenant, ids, versions, digests}, "token_claims_pkey")
			}
		})
	}
	t.Run("bounded dependent transfer links", func(t *testing.T) {
		const links = `INSERT INTO session_store.session_transfer_links
 (tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery)
 SELECT 'plan-a','plan-dense-'||lpad(n::text,6,'0'),
 CASE WHEN n<=9001 THEN 'plan-dense-000001' ELSE 'plan-dense-009002' END,
 1,1,'https://archive.invalid','plan','response'
 FROM generate_series(2,12001) n WHERE n<>9002;
 ANALYZE session_store.session_transfer_links;`
		if _, err := conn.Exec(ctx, links); err != nil {
			t.Fatal("seed skewed retained transfer links in the real FK schema", err)
		}
		args := []any{"plan-a", []string{"plan-dense-000001"}, int32(32)}
		for sample := range 4 {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			tag, execErr := tx.Exec(ctx, linkDeleteSQL, args...)
			elapsed := time.Since(started)
			rollback := rollbackSessionPlanSample(tx)
			if execErr != nil || rollback != nil || tag.RowsAffected() != 32 {
				t.Fatal("link drain exceeded or missed the requested limit", tag.RowsAffected(), execErr, rollback)
			}
			if sample != 0 {
				t.Logf("warm native link drain %d: %s (%d removed)", sample, elapsed, tag.RowsAffected())
			}
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackSessionPlanSample(tx) }()
		assertSessionSweepPlan(t, ctx, tx, linkDeleteSQL, args, "session_transfer_source_order", "session_transfer_links_pkey")
		// A bounded index probe may land on the next source. It must not turn
		// those neighboring links into mutation candidates for this one.
		other := []any{"plan-a", []string{"plan-dense-009001"}, int32(32)}
		if tag, err := tx.Exec(ctx, linkDeleteSQL, other...); err != nil || tag.RowsAffected() != 0 {
			t.Fatal("an absent source drained neighboring transfer links", tag.RowsAffected(), err)
		}
		assertSessionSweepPlan(t, ctx, tx, linkDeleteSQL, other, "session_transfer_source_order", "session_transfer_links_pkey")
		// The anchor still has thousands of outgoing links. Its payload-only
		// guard must test existence without scanning or cascading through them.
		blocked := []any{"plan-a", "dense", []string{"plan-dense-000001"}}
		assertSessionSweepPlan(t, ctx, tx, deleteSQL, blocked, "session_owner_order|sessions_pkey", "session_transfer_source_order")
	})
}

func rollbackSessionPlanSample(tx pgx.Tx) error {
	cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
	defer done()
	return tx.Rollback(cleanup)
}

func assertSessionSweepPlan(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args []any, indexes ...string) {
	t.Helper()
	rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+sql, args...)
	if err != nil {
		t.Fatal("execute bounded sweep plan", err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	plan := strings.Join(lines, "\n")
	if err != nil || strings.Contains(plan, "Seq Scan on sessions") || strings.Contains(plan, "Seq Scan on token_claims") || strings.Contains(plan, "Seq Scan on session_transfer_links") {
		t.Fatal("sweep plan scanned retained partitions", plan, err)
	}
	for _, index := range indexes {
		var found bool
		for alternative := range strings.SplitSeq(index, "|") {
			found = found || strings.Contains(plan, alternative)
		}
		if !found {
			t.Fatal("sweep plan lost its bounded lookup", index, plan)
		}
	}
	t.Log(plan)
}
