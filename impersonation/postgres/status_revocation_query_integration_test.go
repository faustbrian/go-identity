//go:build integration

package impersonationpostgres

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Functional authority/replay/rollback proof remains in the original Work test.
// This measures unchanged owner SQL directly, not a purported Work tracer.
func TestStatusRevocationQueryEvidencePostgres(t *testing.T) {
	f := newStatusRevocationFixture(t, "active")
	prior := statusRevocationQuerySource(t, f, "target-user")
	current := statusRevocationQuerySource(t, f, "request-admin")
	seedStatusRevocationQueryHistory(t, f)
	logStatusRevocationQueryContext(t, f)
	for _, tc := range []struct {
		name  string
		prior int
	}{{"dense", 0}, {"sparse", 3990}, {"terminal", 4000}} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []time.Duration
			for sample := range 5 {
				tx := m24Must(f.pool.Raw().Begin(f.ctx))
				func() {
					defer func() { _ = tx.Rollback(f.ctx) }()
					m24Must(tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`))
					if tc.prior != 0 {
						// Representative retained terminal distribution, using a real
						// earlier original source. No prepared Work is fabricated.
						// Same explicit native bindings as the owner's Work, so the
						// server does not deduce $2 from both of its uses.
						args := append(statusRevocationQueryIntent(prior), int16(tc.prior), string(f.grant))
						seeded := revocationNativeQuery(t, f.ctx, tx, statusRevocationInsertSQL+` AND g.grant_id IN
 (SELECT grant_id FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id<>$10 ORDER BY grant_id COLLATE "C" LIMIT $9)`, args)
						for seeded.Next() {
						}
						seeded.Close()
						if err := seeded.Err(); err != nil || seeded.CommandTag().RowsAffected() != int64(tc.prior) {
							t.Fatal("retained terminal distribution", seeded.CommandTag().RowsAffected(), err)
						}
						m24Must(tx.Exec(f.ctx, statusRevocationActiveSQL, string(prior.TenantID), string(prior.CommandID), string(prior.UserID), prior.OccurredAt))
					}
					started := time.Now()
					statusRevocationQueryPipeline(t, f.ctx, tx, current, int64(4000-tc.prior), sample == 0)
					elapsed := time.Since(started)
					if sample > 1 {
						samples = append(samples, elapsed)
					}
					if sample == 0 && tc.prior == 0 {
						measureStatusRevocationReaders(t, f, tx)
					}
				}()
			}
			t.Logf("three warm six-statement direct native pipeline samples=%v; setup/BEGIN/rollback excluded", samples)
		})
	}
	// The native participant's six statements are one finite batch, not one
	// round trip per grant. Include the real owning command at the same volume.
	m24Must(executeStatusRevocationSource(f.ctx, f.status, statusRevocationRequest(t, "request-admin", "identity.user.restore", 2, 2)))
	request := statusRevocationRequest(t, "request-admin", "identity.user.suspend", 3, 3)
	started := time.Now()
	result := m24Must(executeStatusRevocationSource(f.ctx, f.status, request))
	elapsed := time.Since(started)
	var terminal, active, checkpoints int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity_impersonation.status_revocations WHERE tenant_id=$1 AND source_command_id=$2 AND source_user_id=$3),
 (SELECT count(*) FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND actor_id=$3 AND state='active'),
 (SELECT count(*) FROM identity.status_impersonation_checkpoints WHERE tenant_id=$1 AND command_id=$2)`,
		string(request.TenantID), string(request.CommandID), string(request.UserID)).Scan(&terminal, &active, &checkpoints)
	if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || terminal != 4000 || active != 0 || checkpoints != 1 {
		t.Fatal("representative original owner failed terminal effect/checkpoint", terminal, active, checkpoints, err)
	}
	t.Logf("actual original public suspend with 4000 affected active storage rows=%s; six added participant statements, one Kernel checkpoint INSERT; includes public admission, directory/audit/outbox/journal and commit; one workload sample, not throughput", elapsed)
	for _, filter := range []inventoryFilter{{}, {actorID: "request-admin"}, {targetID: "target-user"}} {
		var samples []time.Duration
		for sample := range 4 {
			started := time.Now()
			page := m24Must(f.native.readFilteredGrantInventory(f.ctx, "m24-tenant", "", 101, time.Now().UTC(), filter))
			elapsed := time.Since(started)
			if len(page) != 101 {
				t.Fatal("selected durable reader did not return full bounded page", len(page))
			}
			for _, entry := range page {
				if entry.Status != impersonation.StatusRevoked || entry.Version != 4 {
					t.Fatal("selected durable reader lost terminal snapshot")
				}
			}
			if sample != 0 {
				samples = append(samples, elapsed)
			}
		}
		t.Logf("selected reader actor-filter=%t target-filter=%t three warm pool/query/decoding samples=%v", filter.actorID != "", filter.targetID != "", samples)
	}
	t.Log("New source statements have no predecessor baseline. Sequential private PostgreSQL, default planner and warm samples; 5001 synthetic retained lineages, 4001 dense plus ten 100-row tenants, copied opaque envelope widths, no real bearer for bulk rows. This establishes finite local cost/access shape, not production-scale latency, contention or capacity.")
}

func statusRevocationQuerySource(t *testing.T, f *statusRevocationFixture, user identity.UserID) kernel.StatusImpersonationScope {
	t.Helper()
	request := statusRevocationRequest(t, user, "identity.user.suspend", 1, 1)
	result := m24Must(executeStatusRevocationSource(f.ctx, f.status, request))
	if result.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine source did not commit")
	}
	var scope kernel.StatusImpersonationScope
	var aggregate, authority string
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT tenant_id,user_id,command_id,cascade_id,generation,aggregate_version::text,authority_version::text,trigger_event_id,requested_at
 FROM identity.status_cascades WHERE tenant_id=$1 AND command_id=$2`, string(request.TenantID), string(request.CommandID)).Scan(
		&scope.TenantID, &scope.UserID, &scope.CommandID, &scope.CascadeID, &scope.Generation, &aggregate, &authority, &scope.EventID, &scope.OccurredAt)
	if err == nil {
		scope.AggregateVersion, err = strconv.ParseUint(aggregate, 10, 64)
	}
	if err == nil {
		scope.AuthorityVersion, err = strconv.ParseUint(authority, 10, 64)
	}
	if err != nil || scope.UserID != user || scope.AggregateVersion != 2 || scope.AuthorityVersion != 2 || scope.Generation != 1 {
		t.Fatal("genuine original source binding did not persist", err)
	}
	return scope
}

func statusRevocationQueryIntent(scope kernel.StatusImpersonationScope) []any {
	return []any{string(scope.TenantID), string(scope.UserID), scope.OccurredAt, string(scope.CascadeID), string(scope.CommandID), scope.EventID,
		strconv.FormatUint(scope.AggregateVersion, 10), strconv.FormatUint(scope.AuthorityVersion, 10)}
}

func statusRevocationQueryPipeline(t *testing.T, ctx context.Context, tx pgx.Tx, scope kernel.StatusImpersonationScope, want int64, explain bool) {
	t.Helper()
	key := []any{string(scope.TenantID), string(scope.UserID), scope.OccurredAt}
	for _, operation := range []struct {
		name, sql string
		args      []any
	}{
		{"lock", statusRevocationLockSQL, key}, {"lineage", statusRevocationScopeSQL, append(slices.Clone(key), int16(1))},
		{"marker", statusRevocationInsertSQL, statusRevocationQueryIntent(scope)},
		{"active-terminal", statusRevocationActiveSQL, []any{string(scope.TenantID), string(scope.CommandID), string(scope.UserID), scope.OccurredAt}},
		{"remaining", statusRevocationRemainingSQL, key},
		{"recovery", statusRevocationRecoverySQL, []any{string(scope.TenantID), string(scope.CommandID), string(scope.UserID)}},
	} {
		query := operation.sql
		if explain {
			query = "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + query
		}
		rows := revocationNativeQuery(t, ctx, tx, query, operation.args)
		if explain {
			var raw []byte
			if !rows.Next() {
				t.Fatal(operation.name, rows.Err())
			}
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			rows.Close()
			if rows.Err() != nil {
				t.Fatal(operation.name, rows.Err())
			}
			var bindings []string
			for i, arg := range operation.args {
				bindings = append(bindings, fmt.Sprintf("$%d=%T", i+1, arg))
			}
			t.Logf("%s exact SQL=%s; Work-equivalent fixed binary codec bindings=%s; executed direct plan=%s", operation.name, operation.sql, strings.Join(bindings, ", "), raw)
			continue
		}
		switch operation.name {
		case "lock":
			var count int64
			if !rows.Next() || rows.Scan(&count) != nil || count != want {
				rows.Close()
				t.Fatal("eligible original row count", count, want)
			}
		case "lineage":
			var count, active int64
			var valid bool
			if !rows.Next() || rows.Scan(&count, &active, &valid) != nil || count != want || active != want || !valid {
				rows.Close()
				t.Fatal("lineage count/validity", count, active, valid, want)
			}
		case "remaining", "recovery":
			var exists bool
			if !rows.Next() || rows.Scan(&exists) != nil || exists != (operation.name == "recovery" && want != 0) {
				rows.Close()
				t.Fatal("terminal/recovery predicate", operation.name, exists, want)
			}
		}
		for rows.Next() {
		}
		if rows.Err() != nil {
			rows.Close()
			t.Fatal(operation.name, rows.Err())
		}
		if (operation.name == "marker" || operation.name == "active-terminal") && rows.CommandTag().RowsAffected() != want {
			rows.Close()
			t.Fatal("terminal cardinality", operation.name, rows.CommandTag().RowsAffected(), want)
		}
		rows.Close()
	}
	var persisted int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM identity_impersonation.status_revocations WHERE tenant_id=$1 AND source_command_id=$2 AND source_user_id=$3`, string(scope.TenantID), string(scope.CommandID), string(scope.UserID)).Scan(&persisted); err != nil || persisted != want {
		t.Fatal("direct original binding/effects", persisted, want, err)
	}
}

func measureStatusRevocationReaders(t *testing.T, f *statusRevocationFixture, tx pgx.Tx) {
	t.Helper()
	guardTail := strings.SplitN(statusRevocationSchemaSQL, "IF EXISTS(", 2)
	if len(guardTail) != 2 {
		t.Fatal("status fence predicate missing")
	}
	guard, _, found := strings.Cut(guardTail[1], ") THEN")
	if !found {
		t.Fatal("status fence predicate changed")
	}
	guard = strings.NewReplacer("NEW.tenant_id", "$1", "NEW.grant_id", "$2").Replace(guard)
	for _, operation := range []struct {
		name, sql, baseline string
		filter              string
	}{
		{"point", statusRevocationSnapshotSQL, quorumSnapshotSQL, ""}, {"terminal-fence", guard, "", ""},
		{"inventory", statusRevocationInventorySQL, fixedGrantInventorySQL, ""},
		{"actor", statusRevocationInventoryByActorSQL, fixedGrantInventoryByActorSQL, "request-admin"},
		{"target", statusRevocationInventoryByTargetSQL, fixedGrantInventoryByTargetSQL, "target-user"},
	} {
		partitions := []string{"dense", "sparse", "deep", "exhausted", "missing"}
		if operation.name == "point" || operation.name == "terminal-fence" {
			partitions = []string{"dense", "sparse", "exhausted", "missing"}
		}
		for _, partition := range partitions {
			point := operation.name == "point" || operation.name == "terminal-fence"
			key := []any{"m24-tenant", "", int(101)}
			if point {
				key = []any{"m24-tenant", statusRevocationQueryID(1)}
			}
			if partition == "missing" {
				key[0] = "absent-tenant"
			}
			if partition == "sparse" {
				key[0] = "sparse-0"
				if point {
					key[1] = statusRevocationQueryID(4001)
				}
			}
			if !point && partition == "deep" {
				key[1] = statusRevocationQueryID(3990)
			}
			if partition == "exhausted" {
				key[1] = strings.Repeat("z", 22)
			}
			if !point && operation.filter != "" {
				filter := operation.filter
				if partition == "sparse" {
					filter = "unrelated-target"
					if operation.name == "actor" {
						filter = "unrelated-actor"
					}
				}
				key = append(key, filter)
			}
			statement := m24Must(tx.Conn().Prepare(f.ctx, "", operation.sql))
			var raw []byte
			if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+operation.sql, key...).Scan(&raw); err != nil {
				t.Fatal(operation.name, partition, err)
			}
			limit := 101
			if point {
				limit = 1
			}
			var samples []time.Duration
			var returned int
			for sample := range 4 {
				started := time.Now()
				rows := m24Must(tx.Query(f.ctx, operation.sql, key...))
				count := 0
				for rows.Next() {
					count++
				}
				rows.Close()
				if rows.Err() != nil {
					t.Fatal(operation.name, rows.Err())
				}
				elapsed := time.Since(started)
				if sample > 0 {
					samples = append(samples, elapsed)
				}
				returned = count
			}
			empty := partition == "missing" || partition == "exhausted" || operation.name == "terminal-fence" && partition == "sparse"
			if empty {
				if returned != 0 {
					t.Fatal("missing/exhausted reader", returned)
				}
			} else if returned < 1 || returned > limit {
				t.Fatal("bounded reader cardinality", returned, limit)
			}
			var bindings []string
			for i, arg := range key {
				bindings = append(bindings, fmt.Sprintf("$%d=%T", i+1, arg))
			}
			t.Logf("reader=%s partition=%s exact SQL=%s; actual pgx bindings=%s OIDs=%v returned=%d; three warm direct samples=%v; plan=%s", operation.name, partition, operation.sql, strings.Join(bindings, ", "), statement.ParamOIDs, returned, samples, raw)
			if partition == "dense" && operation.baseline != "" {
				var baselinePlan []byte
				if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+operation.baseline, key...).Scan(&baselinePlan); err != nil {
					t.Fatal("existing fixed projection cost baseline", err)
				}
				var baselineSamples []time.Duration
				for sample := range 4 {
					started := time.Now()
					rows := m24Must(tx.Query(f.ctx, operation.baseline, key...))
					for rows.Next() {
					}
					rows.Close()
					if rows.Err() != nil {
						t.Fatal("baseline read", rows.Err())
					}
					if sample != 0 {
						baselineSamples = append(baselineSamples, time.Since(started))
					}
				}
				t.Logf("reader=%s existing fixed SQL=%s; same dense keys/corpus native pgx bindings; three warm raw baseline samples=%v; plan=%s; cost comparison only: old projection cannot represent status-origin terminal provenance", operation.name, operation.baseline, baselineSamples, baselinePlan)
			}
		}
	}
}

func statusRevocationQueryID(n int) string { return string(storageTestGrant(uint64(n)).id) }

func seedStatusRevocationQueryHistory(t *testing.T, f *statusRevocationFixture) {
	t.Helper()
	// Bulk rows model native storage width/selectivity only. They borrow no
	// credential: synthetic derived digests have no corresponding bearer.
	for _, sql := range []string{
		`INSERT INTO identity_impersonation.grants(tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 SELECT CASE WHEN n<=4000 THEN g.tenant_id ELSE 'sparse-'||((n-4001)/100)::text END,
 translate(rtrim(encode(decode(lpad(to_hex(n),32,'0'),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN n<=4000 THEN g.requester_id ELSE 'unrelated-actor' END,CASE WHEN n<=4000 THEN g.target_id ELSE 'unrelated-target' END,
 g.request_digest,g.encrypted_payload,g.requested_at,g.expires_at,'approved',2,1
 FROM identity_impersonation.grants g CROSS JOIN generate_series(1,5000) n WHERE g.tenant_id='m24-tenant' AND g.grant_id=$1`,
		`INSERT INTO identity_impersonation.approvals(tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,request_version)
 SELECT g.tenant_id,g.grant_id,translate(rtrim(encode(set_byte(decode(translate(g.grant_id,'-_','+/')||'==','base64'),0,1),'base64'),'='),'+/','-_'),
 g.requester_id,g.target_id,g.request_digest,p.approver_id,p.encrypted_payload,p.decided_at,1
 FROM identity_impersonation.grants g CROSS JOIN identity_impersonation.approvals p
 WHERE p.tenant_id='m24-tenant' AND p.grant_id=$1 AND NOT(g.tenant_id=p.tenant_id AND g.grant_id=p.grant_id)`,
		`INSERT INTO identity_impersonation.active_grants
 (tenant_id,grant_id,activation_command_id,approval_command_id,actor_id,target_id,approver_id,request_digest,scope,policy_id,policy_version,actor_version,target_version,approver_version,approver_authority_version,authority_namespace,parent_id,parent_version,parent_digest_key,parent_digest,derived_digest_key,derived_digest,started_at,expires_at,state,version)
 SELECT g.tenant_id,g.grant_id,translate(rtrim(encode(set_byte(decode(translate(g.grant_id,'-_','+/')||'==','base64'),0,2),'base64'),'='),'+/','-_'),
 p.command_id,g.requester_id,g.target_id,p.approver_id,g.request_digest,a.scope,a.policy_id,a.policy_version,a.actor_version,a.target_version,a.approver_version,a.approver_authority_version,a.authority_namespace,a.parent_id,a.parent_version,a.parent_digest_key,a.parent_digest,a.derived_digest_key,decode(md5(g.grant_id)||md5(g.grant_id),'hex'),a.started_at,a.expires_at,'active',3
 FROM identity_impersonation.grants g JOIN identity_impersonation.approvals p USING(tenant_id,grant_id)
 CROSS JOIN identity_impersonation.active_grants a WHERE a.tenant_id='m24-tenant' AND a.grant_id=$1
 AND NOT(g.tenant_id=a.tenant_id AND g.grant_id=a.grant_id)`,
	} {
		m24Must(f.pool.Raw().Exec(f.ctx, sql, string(f.grant)))
	}
	m24Exec(t, f.ctx, f.pool, `ANALYZE identity_impersonation.grants; ANALYZE identity_impersonation.approvals; ANALYZE identity_impersonation.active_grants; ANALYZE identity_impersonation.status_revocations; ANALYZE identity.status_cascades`)
}

func logStatusRevocationQueryContext(t *testing.T, f *statusRevocationFixture) {
	t.Helper()
	var engine, columns, indexes, settings string
	var total, dense, sparse int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(table_name||'.'||column_name||':'||udt_name,', ' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema IN ('identity_impersonation','identity') AND table_name IN ('grants','approvals','active_grants','status_revocations','status_cascades')),
 (SELECT string_agg(indexdef||' valid='||indisvalid::text,E'\n' ORDER BY indexname) FROM pg_indexes JOIN pg_class ON relname=indexname JOIN pg_index ON indexrelid=pg_class.oid WHERE schemaname='identity_impersonation'),
 (SELECT string_agg(name||'='||setting,', ' ORDER BY name) FROM pg_settings WHERE name IN ('enable_seqscan','enable_indexscan','enable_bitmapscan','random_page_cost','shared_buffers','work_mem')),
 count(*),count(*) FILTER(WHERE tenant_id='m24-tenant'),count(DISTINCT tenant_id) FROM identity_impersonation.grants`).Scan(&engine, &columns, &indexes, &settings, &total, &dense, &sparse)
	if err != nil || total != 5001 || dense != 4001 || sparse != 11 {
		t.Fatal("representative native context", total, dense, sparse, err)
	}
	t.Logf("engine=%s; actual columns=%s; usable indexes=%s; planner=%s; grants=%d dense=%d tenants=%d", engine, columns, indexes, settings, total, dense, sparse)
}
