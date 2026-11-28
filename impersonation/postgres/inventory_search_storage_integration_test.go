//go:build integration

package impersonationpostgres

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	database "github.com/faustbrian/go-postgres"
)

func TestImpersonationGrantInventoryStorageExactSearchPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installDenialMigrationTestStorage(t, ctx, pool)
	service := &Service{pool: pool, denial: true, quorumMode: singleApprovalStorage}
	var grants []grantRecord
	for number := uint64(1); number <= 9; number++ {
		grant := storageTestGrant(number)
		grant.requester, grant.target = "other-actor", "other-target"
		grants = append(grants, grant)
	}
	slices.SortFunc(grants, func(a, b grantRecord) int {
		if a.id < b.id {
			return -1
		}
		if a.id > b.id {
			return 1
		}
		return 0
	})
	grants[2].requester, grants[6].requester = "exact-party", "exact-party"
	grants[4].target, grants[7].target = "exact-party", "exact-party"
	grants[1].requester, grants[3].target = "exact-party-suffix", "EXACT-PARTY"
	grants[8].tenant, grants[8].requester = "foreign-tenant", "exact-party"
	foreignTarget := storageTestGrant(100)
	foreignTarget.tenant, foreignTarget.requester, foreignTarget.target = "foreign-tenant", "foreign-actor", "exact-party"
	grants = append(grants, foreignTarget)
	for _, grant := range grants {
		m24Exec(t, ctx, pool, grantInsertSQL, grantInsertArgs(grant)...)
	}
	before := snapshotInventorySearchStorageState(t, ctx, pool)
	for _, item := range []struct {
		name   string
		filter inventoryFilter
		want   []grantRecord
	}{
		{"actor", inventoryFilter{actorID: "exact-party"}, []grantRecord{grants[2], grants[6]}},
		{"target", inventoryFilter{targetID: "exact-party"}, []grantRecord{grants[4], grants[7]}},
		{"missing-actor", inventoryFilter{actorID: "missing-party"}, nil},
		{"missing-target", inventoryFilter{targetID: "missing-party"}, nil},
	} {
		t.Run(item.name, func(t *testing.T) {
			var after impersonation.GrantID
			for _, want := range item.want {
				page := m24Must(service.readFilteredGrantInventory(ctx, "tenant-a", after, 1, want.requestedAt, item.filter))
				expected := []impersonation.GrantInventoryEntry{{GrantID: want.id, ActorID: want.requester, TargetID: want.target,
					RequestedAt: want.requestedAt, GrantExpiresAt: want.expiresAt, Status: impersonation.StatusPendingApproval, Version: 1}}
				if !reflect.DeepEqual(page, expected) {
					t.Fatal("exact party selection did not precede the ordered page limit", page, expected)
				}
				after = want.id
			}
			for _, tenant := range []identity.TenantID{"tenant-a", "missing-tenant"} {
				page, err := service.readFilteredGrantInventory(ctx, tenant, after, 1, grants[0].requestedAt, item.filter)
				if err != nil || page == nil || len(page) != 0 {
					t.Fatal("exact search disclosed another party or tenant, or lost its empty page", page, err)
				}
			}
		})
	}
	if !reflect.DeepEqual(snapshotInventorySearchStorageState(t, ctx, pool), before) {
		t.Fatal("filtered storage inventory changed durable state")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if page, err := service.readFilteredGrantInventory(canceled, "tenant-a", "", 1, grants[0].requestedAt, inventoryFilter{actorID: "exact-party"}); err == nil || page != nil {
		t.Fatal("canceled exact inventory search returned a page", page, err)
	}
	for _, filter := range []inventoryFilter{{actorID: "exact-party", targetID: "exact-party"}, {actorID: "bad actor"}, {targetID: "bad target"}} {
		if page, err := service.readFilteredGrantInventory(ctx, "tenant-a", "", 1, grants[0].requestedAt, filter); err == nil || page != nil {
			t.Fatal("invalid exact inventory filter returned a page", page, err)
		}
	}
}

func snapshotInventorySearchStorageState(t *testing.T, ctx context.Context, pool *database.Pool) map[string]string {
	t.Helper()
	state := make(map[string]string)
	for _, table := range []string{"grants", "approvals", "active_grants", "denials", "revocations", "stops", "stop_proofs"} {
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(retained) ORDER BY to_jsonb(retained)::text),'[]'::jsonb)::text FROM identity_impersonation.`+table+` retained`).Scan(&snapshot); err != nil {
			t.Fatal("snapshot retained impersonation storage", table, err)
		}
		state[table] = snapshot
	}
	return state
}

func TestImpersonationGrantInventoryStorageSearchQueryEvidencePostgres(t *testing.T) {
	for _, mode := range []struct {
		name    string
		profile approvalStorageProfile
	}{
		{"fixed", singleApprovalStorage},
		{"mixed", directStartStorage},
	} {
		t.Run(mode.name, func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			installDenialMigrationTestStorage(t, ctx, pool)
			seedRevocationQueryHistory(t, ctx, pool)
			seedSelfStopQueryHistory(t, ctx, pool)
			seedInventoryDenialQueryHistory(t, ctx, pool)
			var inheritedLast string
			if err := pool.Raw().QueryRow(ctx, `SELECT max(grant_id COLLATE "C") FROM identity_impersonation.grants WHERE tenant_id='tenant-dense'`).Scan(&inheritedLast); err != nil {
				t.Fatal("resolve inherited lifecycle boundary", err)
			}
			seedInventorySearchSparseGrants(t, ctx, pool)
			if mode.profile == directStartStorage {
				for _, migration := range m24Must((DirectStartMigrationSource{}).Load(ctx))[9:] {
					m24Exec(t, ctx, pool, migration.UpSQL())
				}
				seedInventoryDirectQueryHistory(t, ctx, pool)
				seedInventoryMaximumQuorum(t, ctx, pool)
			}
			m24Exec(t, ctx, pool, `ANALYZE identity_impersonation.grants; ANALYZE identity_impersonation.approvals; ANALYZE identity_impersonation.active_grants`)
			var deep, last string
			if err := pool.Raw().QueryRow(ctx, `SELECT grant_id FROM identity_impersonation.grants WHERE tenant_id='tenant-dense' ORDER BY grant_id COLLATE "C" OFFSET 15000 LIMIT 1`).Scan(&deep); err != nil {
				t.Fatal("resolve deep exact-search keyset boundary", err)
			}
			if err := pool.Raw().QueryRow(ctx, `SELECT max(grant_id COLLATE "C") FROM identity_impersonation.grants WHERE tenant_id='tenant-dense'`).Scan(&last); err != nil {
				t.Fatal("resolve exhausted exact-search keyset boundary", err)
			}
			for _, indexed := range []bool{false, true} {
				phase := "before-search-indexes"
				if indexed {
					phase = "indexed"
					for _, migration := range m24Must((GrantInventorySearchMigrationSource{}).Load(ctx)) {
						m24Exec(t, ctx, pool, migration.UpSQL())
					}
					m24Exec(t, ctx, pool, `ANALYZE identity_impersonation.grants`)
					logInventorySearchIndexCosts(t, ctx, pool)
				}
				t.Run(phase, func(t *testing.T) {
					for _, role := range []string{"actor", "target"} {
						cases := []struct{ name, tenant, after, party string }{
							{"empty-tenant", "tenant-missing", "", "requester"},
							{"empty-party", "tenant-dense", "", "missing-party"},
							{"dense", "tenant-dense", "", "requester"},
							{"sparse", "tenant-dense", "", "sparse-party"},
							{"sparse-tenant", "tenant-sparse-0", "", "requester"},
							{"deep", "tenant-dense", deep, "requester"},
							{"exhausted", "tenant-dense", last, "requester"},
						}
						if mode.profile == directStartStorage {
							cases = append(cases, struct{ name, tenant, after, party string }{"mixed-direct-tail", "tenant-dense", inheritedLast, "requester"},
								struct{ name, tenant, after, party string }{"maximum-quorum", "tenant-maximum", "", "requester"})
						}
						for _, item := range cases {
							t.Run(role+"/"+item.name, func(t *testing.T) {
								party := item.party
								filter := inventoryFilter{actorID: identity.UserID(party)}
								query, column, index := fixedGrantInventoryByActorSQL, "requester_id", "grant_inventory_by_actor"
								if mode.profile == directStartStorage {
									query = mixedGrantInventoryByActorSQL
								}
								if role == "target" {
									if party == "requester" {
										party = "target"
									}
									filter = inventoryFilter{targetID: identity.UserID(party)}
									query, column, index = fixedGrantInventoryByTargetSQL, "target_id", "grant_inventory_by_target"
									if mode.profile == directStartStorage {
										query = mixedGrantInventoryByTargetSQL
									}
								}
								measureInventorySearchQuery(t, ctx, pool, mode.profile, query, column, index, item.tenant, item.after, party, filter, indexed)
							})
						}
					}
				})
			}
			t.Log("Exact searches use one bounded primary-read statement, the same retained lifecycle decoders and no per-entry round trips. Baseline and candidate use identical populated history and native pgx bindings, a default planner and five warm reader samples. Sequential task-owned PostgreSQL has no competing load; authentication, current permission checks and access audit are excluded, so this is not production latency or concurrency-capacity proof.")
		})
	}
}

func seedInventorySearchSparseGrants(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	g := storageTestGrant(1)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version)
 SELECT 'tenant-dense',
 translate(rtrim(encode(set_byte(decode(lpad(to_hex(n),32,'0'),'hex'),0,5),'base64'),'='),'+/','-_'),
 'sparse-party','sparse-party-target',$1,decode(repeat(md5(n::text),128),'hex'),$2,$3,'pending_approval',1
 FROM generate_series(1,32) n`, g.digest[:], g.requestedAt, g.expiresAt)
}

func measureInventorySearchQuery(t *testing.T, ctx context.Context, pool *database.Pool, profile approvalStorageProfile, query, column, index, tenant, after, party string, filter inventoryFilter, indexed bool) {
	t.Helper()
	const limit = 101
	if column == "target_id" && party == "sparse-party" {
		party = "sparse-party-target"
		filter.targetID = identity.UserID(party)
	}
	args := []any{tenant, after, int(limit), party}
	want := make([]impersonation.GrantID, 0, limit)
	rows := m24Must(pool.Raw().Query(ctx, `SELECT grant_id FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND `+column+`=$4 AND grant_id>$2 COLLATE "C" ORDER BY grant_id COLLATE "C" LIMIT $3`, args...))
	for rows.Next() {
		var id impersonation.GrantID
		if err := rows.Scan(&id); err != nil {
			t.Fatal("read exact-search expected keys", err)
		}
		want = append(want, id)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	connection := m24Must(pool.Raw().Acquire(ctx))
	statement, err := connection.Conn().Prepare(ctx, "", query)
	if err != nil {
		connection.Release()
		t.Fatal("prepare actual exact-search statement", err)
	}
	if !slices.Equal(statement.ParamOIDs, []uint32{25, 25, 20, 25}) {
		connection.Release()
		t.Fatal("native exact-search parameter types changed", statement.ParamOIDs)
	}
	t.Logf("exact SQL=%s; native pgx binding types=%T,%T,%T,%T; inferred parameter OIDs=%v; bounded returned grants=%d", query, args[0], args[1], args[2], args[3], statement.ParamOIDs, len(want))
	var raw []byte
	err = connection.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+query, args...).Scan(&raw)
	connection.Release()
	if err != nil {
		t.Fatal("explain actual native exact-search statement", err)
	}
	var plans []struct{ Plan inventoryQueryPlan }
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode measured exact-search plan", err)
	}
	t.Logf("executed plan=%s", raw)
	if indexed {
		assertInventoryBoundedPlan(t, plans[0].Plan, limit)
		if !inventorySearchPlanUsesIndex(plans[0].Plan, index, column) {
			t.Fatal("default planner did not use the exact tenant-party ordered index", index)
		}
	}
	service := &Service{pool: pool, denial: true, quorumMode: profile}
	var timings []time.Duration
	for sample := range 6 {
		start := time.Now()
		page := m24Must(service.readFilteredGrantInventory(ctx, identity.TenantID(tenant), impersonation.GrantID(after), limit, storageTestGrant(1).requestedAt.Add(2*time.Minute), filter))
		elapsed := time.Since(start)
		got := make([]impersonation.GrantID, 0, len(page))
		for _, entry := range page {
			if entry.Version == 0 || column == "requester_id" && string(entry.ActorID) != party || column == "target_id" && string(entry.TargetID) != party {
				t.Fatal("exact-search reader returned a different party or invalid snapshot", entry)
			}
			got = append(got, entry.GrantID)
		}
		if page == nil || !slices.Equal(got, want) {
			t.Fatal("exact-search reader lost the stable bounded primary-key page", got, want)
		}
		if sample > 0 {
			timings = append(timings, elapsed)
		}
	}
	t.Logf("five warm complete storage-reader samples=%v; includes pool acquisition, one real pgx query and strict lifecycle decoding; setup, EXPLAIN and expected-key query excluded", timings)
}

func inventorySearchPlanUsesIndex(plan inventoryQueryPlan, index, column string) bool {
	if plan.Relation == "grants" && plan.Index == index && strings.Contains(plan.IndexCondition, "tenant_id") && strings.Contains(plan.IndexCondition, column) {
		return true
	}
	for _, child := range plan.Plans {
		if inventorySearchPlanUsesIndex(child, index, column) {
			return true
		}
	}
	return false
}

func logInventorySearchIndexCosts(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var version, columns, indexes, distribution string
	var count, tableBytes, primaryBytes, actorBytes, targetBytes int64
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(column_name||':'||udt_name,', ' ORDER BY ordinal_position) FROM information_schema.columns
  WHERE table_schema='identity_impersonation' AND table_name='grants'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_impersonation' AND tablename='grants'),
 (SELECT string_agg(tenant_id||'/'||requester_id||'/'||target_id||':'||n::text,', ' ORDER BY tenant_id,requester_id,target_id)
  FROM (SELECT tenant_id,requester_id,target_id,count(*) n FROM identity_impersonation.grants GROUP BY tenant_id,requester_id,target_id) counts),
 count(*),pg_total_relation_size('identity_impersonation.grants'),pg_relation_size('identity_impersonation.grants_pkey'),
 pg_relation_size('identity_impersonation.grant_inventory_by_actor'),pg_relation_size('identity_impersonation.grant_inventory_by_target')
 FROM identity_impersonation.grants`).Scan(&version, &columns, &indexes, &distribution, &count, &tableBytes, &primaryBytes, &actorBytes, &targetBytes); err != nil {
		t.Fatal("inspect exact-search database context and measured index footprint", err)
	}
	t.Logf("PostgreSQL=%s; columns=%s; indexes=%s; grant rows=%d; tenant/party cardinalities=%s; grants total bytes including all indexes=%d; primary=%d actor=%d target=%d; added-index bytes=%d (%.2f%% of grants total)", version, columns, indexes, count, distribution, tableBytes, primaryBytes, actorBytes, targetBytes, actorBytes+targetBytes, 100*float64(actorBytes+targetBytes)/float64(tableBytes))
	t.Log("Both B-tree indexes retain every grant and the unique grant-id tie-breaker: no selective predicate or prefix-compression savings are assumed. Each new grant maintains two extra keys; lifecycle-only updates do not change these indexed identity keys. Concurrent builds require extra scans and temporary disk/WAL headroom; synthetic fixture sizes are measured, not production growth/write rates or build-duration proof. Existing primary key cannot seek the middle party column, while a combined optional-OR statement would weaken exact ordered access-path selection.")
}
