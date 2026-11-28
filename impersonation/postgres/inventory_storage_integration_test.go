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
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func TestImpersonationGrantInventoryStorageLifecyclePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	service, _, _, writes, requester, reviewer, _ := newM24DenialFixture(t, ctx, pool)
	grant := requestM24DenialGrant(t, ctx, service, writes, requester)
	var requestedAt, expiresAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT requested_at,expires_at FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grant)).Scan(&requestedAt, &expiresAt); err != nil {
		t.Fatal("read committed inventory request times", err)
	}
	want := impersonation.GrantInventoryEntry{GrantID: grant, ActorID: "request-admin", TargetID: "target-user",
		RequestedAt: requestedAt.UTC(), GrantExpiresAt: expiresAt.UTC()}
	assertInventory := func(status impersonation.Status, version uint64, now time.Time) {
		t.Helper()
		want.Status, want.Version = status, version
		before := snapshotM24QuorumState(t, ctx, pool)
		got, err := service.readGrantInventory(ctx, requester.Tenant, "", 2, now)
		if err != nil || !reflect.DeepEqual(got, []impersonation.GrantInventoryEntry{want}) {
			t.Fatal("inventory lost the exact primary lifecycle metadata", status, version, got, err)
		}
		if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), before) {
			t.Fatal("storage inventory changed durable state")
		}
	}
	now := service.config.Session.Validation.Clock.Now().UTC()
	assertInventory(impersonation.StatusPendingApproval, 1, now)
	assertInventory(impersonation.StatusExpired, 1, expiresAt)
	approval := m24Must(service.PrepareApproval(ctx, ApproveInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grant, ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("private inventory approval")), Network: "192.0.2.12",
	}))
	if result := m24Must(service.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory fixture approval did not commit")
	}
	assertInventory(impersonation.StatusApproved, 2, service.config.Session.Validation.Clock.Now().UTC())
	start := m24Must(service.PrepareStart(ctx, StartInput{
		Authentication: requester, CommandID: m24Must(identity.NewCommandID()), GrantID: grant, ExpectedVersion: 2, Network: "192.0.2.11",
	}))
	if result := m24Must(service.ExecuteStoppableStart(ctx, start)); result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory fixture activation did not commit")
	}
	var startedAt, childExpiresAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT started_at,expires_at FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grant)).Scan(&startedAt, &childExpiresAt); err != nil {
		t.Fatal("read committed inventory child times", err)
	}
	want.Child = &impersonation.DerivedSessionMetadata{StartedAt: startedAt.UTC(), ExpiresAt: childExpiresAt.UTC()}
	assertInventory(impersonation.StatusActive, 3, service.config.Session.Validation.Clock.Now().UTC())
	assertInventory(impersonation.StatusExpired, 3, childExpiresAt)
	revoke := m24Must(service.PrepareRevoke(ctx, RevokeInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grant, ExpectedVersion: 3,
		Reason: m24Must(impersonation.NewReason("private inventory revocation")), Network: "192.0.2.12",
	}))
	if result := m24Must(service.Execute(ctx, revoke)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory fixture revocation did not commit")
	}
	assertInventory(impersonation.StatusRevoked, 4, service.config.Session.Validation.Clock.Now().UTC())
	assertInventory(impersonation.StatusRevoked, 4, childExpiresAt)
}

func TestImpersonationGrantInventoryStorageKeysetPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	service, _, _, writes, requester, _, _ := newM24DenialFixture(t, ctx, pool)
	var grants []impersonation.GrantID
	for range 3 {
		grants = append(grants, requestM24DenialGrant(t, ctx, service, writes, requester))
	}
	slices.Sort(grants)
	now := service.config.Session.Validation.Clock.Now().UTC()
	var after impersonation.GrantID
	for index := range grants {
		page := m24Must(service.readGrantInventory(ctx, requester.Tenant, after, 1, now))
		if len(page) != 1 || page[0].GrantID != grants[index] || page[0].Status != impersonation.StatusPendingApproval || page[0].Version != 1 || page[0].Child != nil {
			t.Fatal("inventory keyset skipped, repeated or reordered a committed grant", index, page)
		}
		after = page[0].GrantID
	}
	for _, key := range []struct {
		tenant identity.TenantID
		after  impersonation.GrantID
	}{{requester.Tenant, after}, {"foreign-tenant", ""}, {"foreign-tenant", grants[0]}} {
		page, err := service.readGrantInventory(ctx, key.tenant, key.after, 101, now)
		if err != nil || page == nil || len(page) != 0 {
			t.Fatal("empty or foreign inventory disclosed data or failed to return an empty page", err)
		}
	}
}

func TestImpersonationGrantInventoryStoragePartialDenialPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, reviewer, activation := newM24DenialFixture(t, ctx, pool)
	for _, migration := range m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
	policy := &m24QuorumDenialAuthorization{approvals: &m24DistinctQuorumAuthorization{base: writes.base.activation.legacy}, denial: writes}
	cfg.Authorization = policy
	service := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	grant := requestM24DenialGrant(t, ctx, service, writes, requester)
	policy.approvals.grantID = grant
	approval := m24Must(service.PrepareApproval(ctx, ApproveInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grant, ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("private first inventory reviewer")), Network: "192.0.2.12",
	}))
	if result := m24Must(service.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory partial approval did not commit")
	}
	page := m24Must(service.readGrantInventory(ctx, requester.Tenant, "", 101, cfg.Session.Validation.Clock.Now().UTC()))
	if len(page) != 1 || page[0].GrantID != grant || page[0].Status != impersonation.StatusPendingApproval || page[0].Version != 2 || page[0].Child != nil {
		t.Fatal("inventory lost the partial quorum's exact version", page)
	}
	denial := m24Must(service.PrepareDenial(ctx, DenyInput{
		Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grant, ExpectedVersion: 2,
		Reason: m24Must(impersonation.NewReason("private partial inventory denial")), Network: "192.0.2.12",
	}))
	if result := m24Must(service.Execute(ctx, denial)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory partial denial did not commit")
	}
	for _, now := range []time.Time{cfg.Session.Validation.Clock.Now().UTC(), page[0].GrantExpiresAt} {
		denied := m24Must(service.readGrantInventory(ctx, requester.Tenant, "", 101, now))
		want := page[0]
		want.Status, want.Version = impersonation.StatusDenied, 3
		if !reflect.DeepEqual(denied, []impersonation.GrantInventoryEntry{want}) {
			t.Fatal("inventory did not retain partial denial version three after expiry", denied)
		}
	}
}

func TestImpersonationGrantInventoryStorageMixedDirectHistoryPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	positive, _, cfg, writes, requester, _, activation := newM24DenialFixture(t, ctx, pool)
	retained := requestM24DenialGrant(t, ctx, positive, writes, requester)
	for _, migration := range m24Must((DirectStartMigrationSource{}).Load(ctx))[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	startPolicy := &m24KeyedStartAuthorization{activation: writes.base.activation}
	cfg.Authorization = startPolicy
	cfg.Policy = m24Must(impersonation.NewPolicyWithoutApproval(cfg.Policy.ID(), cfg.Policy.Version()))
	service := m24Must(NewServiceWithDirectStart(pool, cfg, activation))
	prepared := m24Must(service.prepareDirectStart(ctx, KeyedDirectStartInput{
		Authentication: requester, Target: "target-user", Duration: 2 * time.Minute, Network: "192.0.2.11",
		Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason: m24Must(impersonation.NewReason("private direct inventory start")),
	}, m24Must(identity.NewCommandID())))
	started := m24Must(service.ExecuteStoppableStart(ctx, prepared))
	if started.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory direct start did not commit")
	}
	direct := impersonation.GrantID(started.Receipt.Binding.RecordID)
	assertPage := func(status impersonation.Status, version uint64, now time.Time) {
		t.Helper()
		page := m24Must(service.readGrantInventory(ctx, requester.Tenant, "", 101, now))
		if len(page) != 2 || page[0].GrantID >= page[1].GrantID {
			t.Fatal("mixed inventory lost a retained grant or C ordering", page)
		}
		for _, entry := range page {
			switch entry.GrantID {
			case retained:
				if entry.Status != impersonation.StatusPendingApproval || entry.Version != 1 || entry.Child != nil {
					t.Fatal("direct inventory reinterpreted a retained positive grant", entry)
				}
			case direct:
				if entry.Status != status || entry.Version != version || entry.Child == nil ||
					!entry.Child.StartedAt.Equal(entry.RequestedAt) || !entry.Child.ExpiresAt.Equal(entry.GrantExpiresAt) {
					t.Fatal("inventory changed direct child lineage or exact version", entry)
				}
			default:
				t.Fatal("mixed inventory returned an uncommitted grant")
			}
		}
	}
	assertPage(impersonation.StatusActive, 1, cfg.Session.Validation.Clock.Now().UTC())
	startPolicy.stopGrant = string(direct)
	stop := m24Must(service.PrepareStop(ctx, StopInput{
		Authentication: StopAuthentication{Tenant: requester.Tenant, Bearer: m24Must(started.Credential.Reveal()),
			CSRF: m24Must(session.ParseCSRFToken(m24Must(started.StopCSRF.Reveal())))},
		CommandID: m24Must(identity.NewCommandID()), Network: "192.0.2.11",
	}))
	if result := m24Must(service.ExecuteStop(ctx, stop, requester.Bearer)); result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("inventory direct stop did not commit")
	}
	assertPage(impersonation.StatusStopped, 2, cfg.Session.Validation.Clock.Now().UTC())
}

func TestImpersonationGrantInventoryStorageQueryEvidencePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installDenialMigrationTestStorage(t, ctx, pool)
	seedRevocationQueryHistory(t, ctx, pool)
	seedSelfStopQueryHistory(t, ctx, pool)
	seedInventoryDenialQueryHistory(t, ctx, pool)
	// The inherited corpus has 20k grants, 15k approvals, 10k children, 5k
	// revocations, 2.5k stops and 2.5k denials: 16k dense grants and forty
	// 100-grant tenants. Populated denial history must use grant-key probes.
	var deep, last string
	if err := pool.Raw().QueryRow(ctx, `SELECT grant_id FROM identity_impersonation.grants WHERE tenant_id='tenant-dense' ORDER BY grant_id COLLATE "C" OFFSET 15000 LIMIT 1`).Scan(&deep); err != nil {
		t.Fatal("resolve representative deep keyset boundary", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT max(grant_id COLLATE "C") FROM identity_impersonation.grants WHERE tenant_id='tenant-dense'`).Scan(&last); err != nil {
		t.Fatal("resolve exhausted keyset boundary", err)
	}
	type queryCase struct {
		name, tenant, after string
	}
	cases := []queryCase{{"empty", "tenant-missing", ""}, {"dense", "tenant-dense", ""},
		{"sparse", "tenant-sparse-0", ""}, {"deep", "tenant-dense", deep}, {"exhausted", "tenant-dense", last}}
	measure := func(t *testing.T, profile approvalStorageProfile, query string, partitions []queryCase) {
		t.Helper()
		service := &Service{pool: pool, denial: true, quorumMode: profile}
		for _, item := range partitions {
			t.Run(item.name, func(t *testing.T) {
				const limit = 101
				args := []any{item.tenant, item.after, int(limit)}
				var want []impersonation.GrantID
				rows := m24Must(pool.Raw().Query(ctx, `SELECT grant_id FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id>$2 COLLATE "C" ORDER BY grant_id COLLATE "C" LIMIT $3`, args...))
				for rows.Next() {
					var key impersonation.GrantID
					if err := rows.Scan(&key); err != nil {
						t.Fatal("read expected bounded primary keys", err)
					}
					want = append(want, key)
				}
				rows.Close()
				if rows.Err() != nil {
					t.Fatal(rows.Err())
				}
				connection := m24Must(pool.Raw().Acquire(ctx))
				statement, err := connection.Conn().Prepare(ctx, "", query)
				if err != nil {
					connection.Release()
					t.Fatal("prepare exact inventory query", err)
				}
				t.Logf("exact SQL=%s; native pgx scalar bindings $1=%T $2=%T $3=%T; inferred parameter OIDs=%v; bounded returned grants=%d", query, args[0], args[1], args[2], statement.ParamOIDs, len(want))
				var raw []byte
				err = connection.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+query, args...).Scan(&raw)
				connection.Release()
				if err != nil {
					t.Fatal("execute exact native inventory plan", err)
				}
				var plans []struct{ Plan inventoryQueryPlan }
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode inventory measured plan", err)
				}
				t.Logf("executed plan=%s", raw)
				assertInventoryBoundedPlan(t, plans[0].Plan, limit)
				var timings []time.Duration
				for sample := range 6 {
					start := time.Now()
					page := m24Must(service.readGrantInventory(ctx, identity.TenantID(item.tenant), impersonation.GrantID(item.after), limit, storageTestGrant(1).requestedAt.Add(2*time.Minute)))
					elapsed := time.Since(start)
					var got []impersonation.GrantID
					for _, entry := range page {
						got = append(got, entry.GrantID)
						if entry.Version == 0 || entry.ActorID != "requester" || entry.TargetID != "target" {
							t.Fatal("measured inventory failed primary snapshot decoding")
						}
					}
					if !slices.Equal(got, want) {
						t.Fatal("measured inventory returned different primary-key page", len(got), len(want))
					}
					if sample > 0 {
						timings = append(timings, elapsed)
					}
				}
				t.Logf("five warm complete durable-reader samples=%v; includes pool acquisition, one pgx query and all exact snapshot decoding; EXPLAIN, corpus setup and expected-key query excluded", timings)
			})
		}
	}
	t.Run("fixed", func(t *testing.T) { measure(t, singleApprovalStorage, fixedGrantInventorySQL, cases) })
	for _, migration := range m24Must((DirectStartMigrationSource{}).Load(ctx))[9:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	seedInventoryDirectQueryHistory(t, ctx, pool)
	seedInventoryMaximumQuorum(t, ctx, pool)
	m24Exec(t, ctx, pool, `ANALYZE identity_impersonation.grants; ANALYZE identity_impersonation.approvals; ANALYZE identity_impersonation.active_grants`)
	logInventoryQueryContext(t, ctx, pool)
	cases = append(cases, queryCase{"maximum-32", "tenant-maximum", ""},
		queryCase{"direct-dense-tail", "tenant-dense", last}, queryCase{"direct-sparse-tail", "tenant-sparse-0", last})
	t.Run("mixed", func(t *testing.T) { measure(t, directStartStorage, mixedGrantInventorySQL, cases) })
	t.Log("New read has no predecessor baseline: one statement per bounded durable page, no per-grant round trips; status is lifecycle observation, not credential authority. Sequential warmed task-owned PostgreSQL, default planner, synthetic retained envelopes, no competing load; excludes authentication, current authorization and mandatory access audit, and does not establish production latency or concurrency capacity.")
}

type inventoryQueryPlan struct {
	Node           string               `json:"Node Type"`
	Relation       string               `json:"Relation Name"`
	Index          string               `json:"Index Name"`
	IndexCondition string               `json:"Index Cond"`
	Recheck        string               `json:"Recheck Cond"`
	Rows           float64              `json:"Actual Rows"`
	Loops          float64              `json:"Actual Loops"`
	Removed        float64              `json:"Rows Removed by Filter"`
	Plans          []inventoryQueryPlan `json:"Plans"`
}

func assertInventoryBoundedPlan(t *testing.T, plan inventoryQueryPlan, limit int) {
	t.Helper()
	if plan.Relation != "" {
		maximum := float64(limit)
		if plan.Relation == "approvals" {
			maximum *= 33
		}
		if (plan.Rows+plan.Removed)*plan.Loops > maximum {
			t.Fatal("inventory plan examined history beyond its page/probe bound", plan.Relation, plan.Node, plan.Index, plan.Rows, plan.Removed, plan.Loops, maximum)
		}
		if plan.Relation == "denials" && plan.Loops > 0 {
			grantKeyed := strings.Contains(plan.IndexCondition, "grant_id") || strings.Contains(plan.Recheck, "grant_id")
			if !grantKeyed || plan.Rows+plan.Removed > 1 {
				t.Fatal("populated denial history was not read by an at-most-one grant-key index probe", plan.Node, plan.Index, plan.IndexCondition, plan.Recheck, plan.Rows, plan.Removed, plan.Loops)
			}
		}
	}
	for _, child := range plan.Plans {
		assertInventoryBoundedPlan(t, child, limit)
	}
}

func seedInventoryDenialQueryHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.denials
 (tenant_id,grant_id,command_id,denier_id,requester_id,target_id,request_digest,
 policy_id,policy_version,before_version,after_version,encrypted_payload,denied_at)
 SELECT tenant_id,grant_id,
 translate(rtrim(encode(set_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),0,65),'base64'),'='),'+/','-_'),
 'denier',requester_id,target_id,request_digest,'policy',18446744073709551615,1,2,
 encrypted_payload,requested_at+interval '1 minute'
 FROM identity_impersonation.grants
 WHERE state='pending_approval' AND get_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),15)%8=5`)
	m24Exec(t, ctx, pool, `ANALYZE identity_impersonation.denials`)
	var total, dense, sparse, tenants int
	var distribution string
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER(WHERE tenant_id='tenant-dense'),count(*) FILTER(WHERE tenant_id='tenant-sparse-0'),
 count(DISTINCT tenant_id),
 (SELECT string_agg(tenant_id||':'||amount::text,', ' ORDER BY tenant_id)
  FROM (SELECT tenant_id,count(*) AS amount FROM identity_impersonation.denials GROUP BY tenant_id) counts)
 FROM identity_impersonation.denials`).Scan(&total, &dense, &sparse, &tenants, &distribution); err != nil ||
		total != 2500 || dense != 2000 || sparse != 12 || tenants != 41 {
		t.Fatal("inspect populated dense and sparse denial history", err, total, dense, sparse, tenants)
	}
	t.Logf("ANALYZE completed on %d retained pending/v1 denial markers across %d tenants; dense=%d sparse-0=%d; actual per-tenant denial counts=%s", total, tenants, dense, sparse, distribution)
}

func seedInventoryDirectQueryHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	g := storageTestGrant(1)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 SELECT CASE WHEN n<=200 THEN 'tenant-dense' ELSE 'tenant-sparse-0' END,
 translate(rtrim(encode(set_byte(decode(lpad(to_hex(n),32,'0'),'hex'),0,9),'base64'),'='),'+/','-_'),
 'requester','target',$1,decode(repeat(md5(n::text),128),'hex'),$2::timestamptz,$2::timestamptz+interval '10 minutes','requested',1,0
 FROM generate_series(1,256) n`, g.digest[:], g.requestedAt)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.active_grants
 (tenant_id,grant_id,activation_command_id,actor_id,target_id,request_digest,
 scope,policy_id,policy_version,actor_version,target_version,authority_namespace,parent_id,parent_version,
 parent_digest_key,parent_digest,derived_digest_key,derived_digest,started_at,expires_at,state,version)
 SELECT tenant_id,grant_id,
 translate(rtrim(encode(set_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),0,10),'base64'),'='),'+/','-_'),
 requester_id,target_id,request_digest,'["address.read","profile.read"]'::jsonb,'policy',1,1,1,
 'operator','parent-session',1,1,request_digest,2,
 decode(md5(grant_id)||md5(grant_id),'hex'),requested_at,expires_at,'active',1
 FROM identity_impersonation.grants WHERE required_approvals=0`)
}

func seedInventoryMaximumQuorum(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	g := storageTestGrant(500001)
	g.tenant = "tenant-maximum"
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'approved',33,32)`, grantInsertArgs(g)...)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,request_version)
 SELECT tenant_id,grant_id,
 translate(rtrim(encode(set_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),0,n),'base64'),'='),'+/','-_'),
 requester_id,target_id,request_digest,'reviewer-'||n::text,encrypted_payload,requested_at+n*interval '1 second',n
 FROM identity_impersonation.grants CROSS JOIN generate_series(1,32) n WHERE tenant_id='tenant-maximum'`)
}

func logInventoryQueryContext(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var version, columns, indexes string
	var grants, approvals, children, denied, revoked, stopped, dense, sparse int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(table_name||'.'||column_name||':'||udt_name,', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_impersonation'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity_impersonation'),
 (SELECT count(*) FROM identity_impersonation.grants),(SELECT count(*) FROM identity_impersonation.approvals),
 (SELECT count(*) FROM identity_impersonation.active_grants),(SELECT count(*) FROM identity_impersonation.denials),
 (SELECT count(*) FROM identity_impersonation.revocations),
 (SELECT count(*) FROM identity_impersonation.stops),
 (SELECT count(*) FROM identity_impersonation.grants WHERE tenant_id='tenant-dense'),
 (SELECT count(*) FROM identity_impersonation.grants WHERE tenant_id='tenant-sparse-0')`).Scan(&version, &columns, &indexes, &grants, &approvals, &children, &denied, &revoked, &stopped, &dense, &sparse); err != nil ||
		grants != 20257 || approvals != 15032 || children != 10256 || denied != 2500 || revoked != 5000 || stopped != 2500 || dense != 16200 || sparse != 156 {
		t.Fatal("inspect actual inventory corpus and migration context", err, grants, approvals, children, denied, revoked, stopped, dense, sparse)
	}
	t.Logf("PostgreSQL=%s; columns=%s; indexes=%s; grants=%d approvals=%d children=%d denials=%d revocations=%d stops=%d dense=%d sparse=%d; retained fixed, zero-threshold and maximum-32 histories share migrated v12 tables", version, columns, indexes, grants, approvals, children, denied, revoked, stopped, dense, sparse)
}
