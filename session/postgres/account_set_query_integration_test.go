//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

type accountSetReadStatement struct {
	sql  string
	args []any
}

// Capture the authenticated reader at its borrowed query boundary, retaining
// ordinary pgx inference. Protected Work uses a different parameter boundary.
type accountSetReadQueryTrace struct {
	conn       *pgx.Conn
	statements []accountSetReadStatement
}

func (q *accountSetReadQueryTrace) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.statements = append(q.statements, accountSetReadStatement{sql: sql, args: append([]any(nil), args...)})
	return q.conn.Query(ctx, sql, args...)
}

func TestAccountSetAuthenticatedReadPointQueryAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	history, err := (AccountSetMigrationSource{Schema: "session_store", Version: 138}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native account-set storage", err)
	}
	if _, err := conn.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install native account-set tables and foreign keys", err)
	}
	parent, _, credential, keys, _ := accountSetStorageFixture(t)
	var now time.Time
	if err := conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	parent.created = now.UTC().Add(-time.Minute).Format(storedTimeLayout)
	parent.expires = now.UTC().Add(time.Hour).Format(storedTimeLayout)
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at)
 SELECT CASE WHEN g<=49900 THEN 'plan-dense' ELSE 'plan-sparse' END,
        'container-'||lpad(g::text,6,'0'),$1,$2,1,1,
        sha256(convert_to('account-set-query-'||g::text,'UTF8')),$3,$4
 FROM generate_series(1,50000) g`, parent.origin, parent.audience, parent.created, parent.expires); err != nil {
		t.Fatal("seed 50,000 native sets with tenant skew", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_members
 (tenant_id,container_id,slot,session_id,family_id,user_id)
 SELECT tenant_id,container_id,slot::smallint,
        container_id||'-session-'||slot::text,
        container_id||'-family-'||slot::text,
        container_id||'-user-'||slot::text
 FROM session_store.session_account_sets
 CROSS JOIN LATERAL generate_series(1,CASE WHEN container_id='container-000001' THEN 8 ELSE 1 END) slot`); err != nil {
		t.Fatal("seed eight-member dense target and one-member sparse target", err)
	}
	var dense, sparse accountSetRecord
	for _, target := range []struct {
		tenant, container string
		members           int
		destination       *accountSetRecord
	}{
		{"plan-dense", "container-000001", 8, &dense},
		{"plan-sparse", "container-049901", 1, &sparse},
	} {
		p := parent
		p.tenant, p.container, p.version = target.tenant, target.container, "1"
		scope := session.SessionSetScope{TenantID: identity.TenantID(p.tenant), ContainerID: p.container, Origin: p.origin, Audience: p.audience}
		digest, err := credential.Digest(keys[1], scope)
		if err != nil {
			t.Fatal(err)
		}
		p.digestVersion, p.digest = int64(digest.KeyVersion), digest.Sum[:]
		var members []session.SessionSetMember
		for slot := 1; slot <= target.members; slot++ {
			members = append(members, session.SessionSetMember{
				Slot: uint8(slot), SessionID: fmt.Sprintf("%s-session-%d", p.container, slot),
				FamilyID: fmt.Sprintf("%s-family-%d", p.container, slot), UserID: identity.UserID(fmt.Sprintf("%s-user-%d", p.container, slot)),
			})
		}
		p.active = members[0].SessionID
		if _, err := conn.Exec(ctx, `UPDATE session_store.session_account_sets SET digest_version=$3,digest=$4,active_session_id=$5
 WHERE tenant_id=$1 AND container_id=$2`, p.tenant, p.container, p.digestVersion, p.digest, p.active); err != nil {
			t.Fatal("bind actual synthetic container credential", err)
		}
		*target.destination, err = p.record(members)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, `ANALYZE session_store.session_account_sets; ANALYZE session_store.session_account_members`); err != nil {
		t.Fatal(err)
	}
	var total, denseCount, sparseCount, memberCount int
	var engine, columns, indexes string
	if err := conn.QueryRow(ctx, `SELECT version(),count(*),
 count(*) FILTER (WHERE tenant_id='plan-dense'),count(*) FILTER (WHERE tenant_id='plan-sparse'),
 (SELECT count(*) FROM session_store.session_account_members),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name IN ('session_account_sets','session_account_members')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='session_store' AND tablename IN ('session_account_sets','session_account_members'))
 FROM session_store.session_account_sets`).Scan(&engine, &total, &denseCount, &sparseCount, &memberCount, &columns, &indexes); err != nil || total != 50000 || denseCount != 49900 || sparseCount != 100 || memberCount != 50007 {
		t.Fatal("wrong native account-set corpus", total, denseCount, sparseCount, memberCount, err)
	}
	t.Logf("engine=%s pgx_mode=%s; sets=%d dense=%d sparse=%d members=%d; columns:\n%s\nindexes:\n%s", engine, conn.Conn().Config().DefaultQueryExecMode, total, denseCount, sparseCount, memberCount, columns, indexes)
	t.Log("new authenticated READ has no predecessor; measure exact captured JOIN and actual ordinary pgx scalar bindings, not protected Work. One discarded warmup and three warm samples; helper includes digest derivation, decoding and the unchanged constant clock probe on matches, but excludes pool acquisition, current-member authority, mutations and commit. Normal unforced planner, freshly analyzed synthetic native tables; no cold-cache, concurrent-load, churn, production or complete endpoint claim.")
	wrongCredential, err := session.NewSessionSetCredential()
	if err != nil {
		t.Fatal(err)
	}
	retainedKeys := append([]session.DigestKey(nil), keys...)
	for _, version := range []uint32{9, 10} {
		key, err := session.NewDigestKey(version, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		retainedKeys = append(retainedKeys, key)
	}
	denseSpec, _ := dense.set.Bindings()
	sparseSpec, _ := sparse.set.Bindings()
	absentScope := denseSpec.Scope()
	absentScope.ContainerID = "container-absent-000001"
	for _, test := range []struct {
		name       string
		scope      session.SessionSetScope
		credential session.SessionSetCredential
		keys       []session.DigestKey
		want       accountSetRecord
		members    int
	}{
		{"dense/eight-members", denseSpec.Scope(), credential, keys[1:], dense, 8},
		{"sparse/one-member", sparseSpec.Scope(), credential, keys[1:], sparse, 1},
		{"dense/absent-set", absentScope, credential, keys[1:], accountSetRecord{}, 0},
		{"dense/wrong-digest", denseSpec.Scope(), wrongCredential, keys[1:], accountSetRecord{}, 0},
		{"dense/four-retained-keys", denseSpec.Scope(), credential, retainedKeys, dense, 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			for sample := 0; sample <= 3; sample++ {
				trace := &accountSetReadQueryTrace{conn: conn.Conn()}
				started := time.Now()
				got, readErr := readAccountSet(ctx, trace, Config{Schema: "session_store", MaximumDuration: 3 * time.Second}, test.scope, test.credential, test.keys)
				clientRead := time.Since(started)
				if test.members == 0 {
					if !errors.Is(readErr, session.ErrSessionSetForbidden) || len(trace.statements) != 1 {
						t.Fatal("absent or unauthenticated set was not denied by one lookup", readErr)
					}
				} else if readErr != nil || !equalAccountSets(got.set, test.want.set) || !equalAccountSetDigest(got.lookup, test.want.lookup) ||
					!got.createdAt.Equal(test.want.createdAt) || !got.expiresAt.Equal(test.want.expiresAt) || len(trace.statements) != 2 {
					t.Fatal("authenticated lookup changed the exact native set or query count", readErr)
				}
				statement := trace.statements[0]
				var encoded []byte
				started = time.Now()
				if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+statement.sql, statement.args...).Scan(&encoded); err != nil {
					t.Fatal("measure exact captured account-set SQL and bindings", err)
				}
				clientExplain := time.Since(started)
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					PlanningTime  float64 `json:"Planning Time"`
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode account-set plan", err)
				}
				plan := plans[0]
				if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.members) {
					t.Fatalf("JOIN returned a different member cardinality: %s", encoded)
				}
				inspectAdminRevokeAllQueryPlan(t, plan.Plan, "session_account_sets", 1)
				inspectAdminRevokeAllQueryPlan(t, plan.Plan, "session_account_members", 8)
				assertAccountSetReadIndexBounds(t, plan.Plan)
				// Two exact-key probes return at most nine heap tuples. Count
				// inclusive root buffers once, not again at their child nodes.
				if plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 64 {
					t.Fatalf("account-set READ exceeded 64 shared-buffer accesses: %s", encoded)
				}
				if sample == 0 {
					types := make([]string, len(statement.args))
					for i, arg := range statement.args {
						types[i] = fmt.Sprintf("%T", arg)
					}
					t.Logf("actual SQL=%s; native binding types=%v; retained_keys=%d", statement.sql, types, len(test.keys))
				} else {
					t.Logf("warm_sample=%d returned=%d helper_queries=%d client_read=%s planning_ms=%g execution_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, test.members, len(trace.statements), clientRead, plan.PlanningTime, plan.ExecutionTime, clientExplain, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
				}
			}
		})
	}
}

func assertAccountSetReadIndexBounds(t *testing.T, root adminRevokePairQueryPlan) {
	t.Helper()
	if root.Index != "" && (root.Relation == "session_account_sets" || root.Relation == "session_account_members") {
		if !strings.Contains(root.IndexCondition, "tenant_id") || !strings.Contains(root.IndexCondition, "container_id") {
			t.Errorf("account-set index must bound both tenant and container, not just returned LIMIT: %+v", root)
		}
	}
	for _, child := range root.Plans {
		assertAccountSetReadIndexBounds(t, child)
	}
}
