//go:build integration

package impersonationpostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestImpersonationReasonRetentionBoundedQueryEvidence(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installRevocationStorage(t, ctx, pool)
	seedRevocationQueryHistory(t, ctx, pool)
	for _, migration := range m24Must((ReasonRetentionMigrationSource{}).Load(ctx))[5:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	seedSelfStopQueryHistory(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.denials
 (tenant_id,grant_id,command_id,denier_id,requester_id,target_id,request_digest,policy_id,policy_version,before_version,after_version,encrypted_payload,denied_at)
 SELECT tenant_id,grant_id,
 translate(rtrim(encode(set_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),0,65),'base64'),'='),'+/','-_'),
 'denier',requester_id,target_id,request_digest,'policy',1,1,2,encrypted_payload,requested_at+interval '1 minute'
 FROM identity_impersonation.grants WHERE state='pending_approval'
 AND get_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),15)%8=5;
 INSERT INTO identity_impersonation.reason_erasures
 (tenant_id,grant_id,requester_id,target_id,request_digest,scope,policy_id,policy_version,required_approvals,
 retention_policy_version,retention_period_us,latest_source_at,erased_at)
 SELECT tenant_id,grant_id,requester_id,target_id,request_digest,ARRAY['address.read','profile.read'],'policy',1,1,
 1,3600000000,expires_at,expires_at+interval '2 hours' FROM identity_impersonation.grants
 WHERE get_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),15)%2=1;
 ANALYZE identity_impersonation.denials; ANALYZE identity_impersonation.reason_erasures`)
	for _, migration := range m24Must((kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}).Load(ctx)) {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT DISTINCT tenant_id,subject,'active',1 FROM identity_impersonation.grants
 CROSS JOIN unnest(ARRAY['requester','target','approver','revoker']) subject;
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'tenant-dense','unrelated-'||n::text,'active',1 FROM generate_series(1,20000) n;
 ANALYZE identity.users; ANALYZE identity_impersonation.reason_erasures`)
	for _, item := range []struct {
		name, tenant string
		number       uint64
	}{
		{"dense", "tenant-dense", 4}, {"sparse", "tenant-sparse-0", 16004}, {"missing", "tenant-missing", 4},
	} {
		g := storageTestGrant(item.number)
		g.tenant = identity.TenantID(item.tenant)
		key := []any{item.tenant, string(g.id)}
		marker := reasonRetentionMeasurementMarker(g)
		for _, operation := range []struct {
			name, sql string
			args      []any
			setup     string
		}{
			{"page-100", reasonErasurePageSQL, []any{item.tenant, "", 100}, ""},
			{"page-deep-1", reasonErasurePageSQL, []any{item.tenant, string(g.id), 1}, ""},
			{"original-history-and-participants", reasonErasureEvidenceSQL, key, ""},
			{"canonical-native-holds", reasonErasureHoldLockSQL, []any{item.tenant, []string{"approver", "requester", "revoker", "target"}}, ""},
			{"holds-waiting-baseline", strings.TrimSuffix(reasonErasureHoldLockSQL, " NOWAIT"), []any{item.tenant, []string{"approver", "requester", "revoker", "target"}}, ""},
			{"grant-lock", reasonErasureGrantLockSQL, key, ""},
			{"grant-waiting-baseline", strings.TrimSuffix(reasonErasureGrantLockSQL, " NOWAIT"), key, ""},
			{"erasure-marker-insert", reasonErasureInsertSQL, marker, ""},
			{"request-payload-update", `UPDATE identity_impersonation.grants SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, key, "marker"},
			{"approval-payload-update", `UPDATE identity_impersonation.approvals SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, key, "marker"},
			{"denial-payload-update", `UPDATE identity_impersonation.denials SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, key, "marker"},
			{"revocation-payload-update", `UPDATE identity_impersonation.revocations SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, key, "marker"},
			{"safe-recovery-projection", erasedRequestMetadataSQL, []any{item.tenant, string(g.id), "requester", "target"}, "erased"},
		} {
			if item.name == "missing" && operation.name == "erasure-marker-insert" {
				// Foreign-key rejection is not a valid new-marker cost sample.
				continue
			}
			t.Run(item.name+"/"+operation.name, func(t *testing.T) {
				setup := func(tx pgx.Tx) {
					if operation.setup == "" || item.name == "missing" {
						return
					}
					if _, err := tx.Exec(ctx, reasonErasureInsertSQL, marker...); err != nil {
						t.Fatal("prepare rollback-only erasure marker", err)
					}
					if operation.setup == "erased" {
						if _, err := tx.Exec(ctx, `UPDATE identity_impersonation.grants SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, key...); err != nil {
							t.Fatal(err)
						}
					}
				}
				measureReasonRetentionQuery(t, ctx, pool, operation.sql, operation.args, setup)
			})
		}
	}
	measureReasonRetentionDirectReaders(t, ctx, pool)
	measureReasonRetentionMaximumQuorum(t, ctx, pool)
	t.Log("new maintenance operation has no predecessor; page-first primary-key selection bounds examined grants to 100, followed by at most 41 native identity candidates and 32 approval rows per grant; each eligible grant adds one marker insert and up to four primary-key payload updates; unchanged terminal snapshot queries are retained native owners, not another lifecycle engine")
	t.Log("measurements include result transfer and driver binding, exclude connection Begin/Rollback, fixture and marker setup; five sequential warm samples have no competing load; 20k dense/sparse synthetic history with 2KiB envelopes is not production scale or concurrent-workload evidence; no new indexes or index-write amplification")
}

func measureReasonRetentionMaximumQuorum(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	g := storageTestGrant(80000)
	g.tenant = "tenant-dense"
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'approved',33,32)`, grantInsertArgs(g)...)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,request_version)
 SELECT g.tenant_id,g.grant_id,
 translate(rtrim(encode(set_byte(set_byte(decode(translate(g.grant_id,'-_','+/')||'==','base64'),0,70),15,n),'base64'),'='),'+/','-_'),
 g.requester_id,g.target_id,g.request_digest,'quorum-'||lpad(n::text,2,'0'),g.encrypted_payload,g.requested_at+n*interval '1 second',n
 FROM identity_impersonation.grants g CROSS JOIN generate_series(1,32) n
 WHERE g.tenant_id=$1 AND g.grant_id=$2`, string(g.tenant), string(g.id))
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant_id,approver_id,'active',1 FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2`, string(g.tenant), string(g.id))
	m24Exec(t, ctx, pool, `ANALYZE identity.users; ANALYZE identity_impersonation.grants; ANALYZE identity_impersonation.approvals`)
	participants := []string{"requester", "target"}
	for i := 1; i <= 32; i++ {
		participants = append(participants, fmt.Sprintf("quorum-%02d", i))
	}
	// SQL acquires canonical locks regardless of native array input ordering.
	marker := reasonRetentionMeasurementMarker(g)
	marker[8] = int16(32)
	for _, operation := range []struct {
		name, sql string
		args      []any
		setup     bool
	}{
		{"history-32", reasonErasureEvidenceSQL, []any{string(g.tenant), string(g.id)}, false},
		{"holds-34", reasonErasureHoldLockSQL, []any{string(g.tenant), participants}, false},
		{"holds-34-waiting-baseline", strings.TrimSuffix(reasonErasureHoldLockSQL, " NOWAIT"), []any{string(g.tenant), participants}, false},
		{"erase-32-approval-envelopes", `UPDATE identity_impersonation.approvals SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, []any{string(g.tenant), string(g.id)}, true},
	} {
		t.Run(operation.name, func(t *testing.T) {
			measureReasonRetentionQuery(t, ctx, pool, operation.sql, operation.args, func(tx pgx.Tx) {
				if operation.setup {
					if _, err := tx.Exec(ctx, reasonErasureInsertSQL, marker...); err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

func measureReasonRetentionDirectReaders(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// Restore only the exact old custody predicates for the baseline, keeping
	// every binding, join and projection otherwise identical to current SQL.
	baselineQuorum := strings.Replace(directQuorumSnapshotSQL, "octet_length(g.request_digest)=32,",
		"octet_length(g.request_digest)=32 AND octet_length(g.encrypted_payload) BETWEEN 1 AND 65536,", 1)
	baselineActivation := strings.Replace(directActivationSelectSQL, "AND g.requested_at=a.started_at AND g.expires_at=a.expires_at",
		"AND g.requested_at=a.started_at AND g.expires_at=a.expires_at\n AND octet_length(g.encrypted_payload) BETWEEN 1 AND 65536", 1)
	for index, tenant := range []identity.TenantID{"tenant-dense", "tenant-sparse-0"} {
		g := storageTestGrant(uint64(50000 + index))
		g.tenant, g.expiresAt = tenant, g.requestedAt.Add(10*time.Minute)
		active := activationStorageTestRow(t, g, storageTestApproval(g))
		active.policy = m24Must(impersonation.NewPolicyWithoutApproval("policy", 1))
		active.approvalID, active.approver, active.approverVersion, active.approverAuthorityVersion = "", "", 0, 0
		active.startedAt, active.expiresAt, active.version = g.requestedAt, g.expiresAt, 1
		active.commandID = identity.CommandID(storageTestGrant(uint64(60000 + index)).id)
		active.derivedDigest.Sum[0], active.derivedDigest.Sum[1] = 90, byte(index)
		m24Exec(t, ctx, pool, directIntentInsertSQL, grantInsertArgs(g)...)
		m24Exec(t, ctx, pool, directActivationInsertSQL, directActivationInsertArgs(active)...)
		for _, operation := range []struct {
			name, sql string
			args      []any
		}{
			{"quorum-baseline", baselineQuorum, []any{string(tenant), string(g.id)}},
			{"quorum-candidate", directQuorumSnapshotSQL, []any{string(tenant), string(g.id)}},
			{"admission-baseline", baselineActivation, []any{string(tenant), "2", active.derivedDigest.Sum[:]}},
			{"admission-candidate", directActivationSelectSQL, []any{string(tenant), "2", active.derivedDigest.Sum[:]}},
		} {
			t.Run(string(tenant)+"/direct-"+operation.name, func(t *testing.T) {
				measureReasonRetentionQuery(t, ctx, pool, operation.sql, operation.args, func(pgx.Tx) {})
			})
		}
	}
}

func reasonRetentionMeasurementMarker(g grantRecord) []any {
	return []any{string(g.tenant), string(g.id), string(g.requester), string(g.target), g.digest[:],
		[]string{"address.read", "profile.read"}, "policy", "18446744073709551615", int16(1), "1", int64(time.Hour / time.Microsecond),
		g.expiresAt, g.expiresAt.Add(2 * time.Hour)}
}

func measureReasonRetentionQuery(t *testing.T, ctx context.Context, pool *database.Pool, query string, args []any, setup func(pgx.Tx)) {
	t.Helper()
	var bindings []string
	for i, arg := range args {
		bindings = append(bindings, fmt.Sprintf("$%d=%T", i+1, arg))
	}
	t.Logf("executed SQL=%s; native pgx bindings=%s", query, strings.Join(bindings, ", "))
	var timings []time.Duration
	var returned, affected int64
	for sample := range 7 {
		tx := m24Must(pool.Raw().Begin(ctx))
		func() {
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
				t.Fatal(err)
			}
			setup(tx)
			sql := query
			if sample == 0 {
				sql = "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + query
			}
			started := time.Now()
			rows := m24Must(tx.Query(ctx, sql, args...))
			var count int64
			for rows.Next() {
				count++
				if sample == 0 {
					var raw []byte
					if err := rows.Scan(&raw); err != nil {
						t.Fatal(err)
					}
					var plans []struct{ Plan impersonationStorageQueryPlan }
					if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode retention plan", err)
					}
					assertReasonRetentionPlan(t, plans[0].Plan)
					t.Logf("measured plan=%s", raw)
				}
			}
			rows.Close()
			if rows.Err() != nil {
				t.Fatal(rows.Err())
			}
			if sample > 1 {
				timings = append(timings, time.Since(started))
				returned, affected = count, rows.CommandTag().RowsAffected()
			}
		}()
	}
	t.Logf("returned=%d affected=%d; five warm native roundtrips=%v", returned, affected, timings)
}

func assertReasonRetentionPlan(t *testing.T, p impersonationStorageQueryPlan) {
	t.Helper()
	if p.Relation != "" && p.Node != "ModifyTable" && (p.Node == "Seq Scan" || (p.Rows+p.Removed)*p.Loops > 100) {
		t.Fatal("retention exceeded bounded primary-key work", p.Relation, p.Node, p.Rows, p.Loops, p.Removed)
	}
	for _, child := range p.Plans {
		assertReasonRetentionPlan(t, child)
	}
}
