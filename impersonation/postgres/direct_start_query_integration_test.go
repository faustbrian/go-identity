//go:build integration

package impersonationpostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestImpersonationDirectStartQueryEvidence(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installDenialMigrationTestStorage(t, ctx, pool)
	seedRevocationQueryHistory(t, ctx, pool)
	seedSelfStopQueryHistory(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.denials
 (tenant_id,grant_id,command_id,denier_id,requester_id,target_id,request_digest,policy_id,policy_version,before_version,after_version,encrypted_payload,denied_at)
 SELECT tenant_id,grant_id,
 translate(rtrim(encode(set_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),0,65),'base64'),'='),'+/','-_'),
 'denier',requester_id,target_id,request_digest,'policy',1,1,2,encrypted_payload,requested_at+interval '1 minute'
 FROM identity_impersonation.grants WHERE state='pending_approval'
 AND get_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),15)%8=5`)
	for _, migration := range m24Must((DirectStartMigrationSource{}).Load(ctx))[9:] {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
	appendOne := func(tx pgx.Tx, query string, args []any) {
		t.Helper()
		rows := revocationNativeQuery(t, ctx, tx, query, args)
		defer rows.Close()
		if rows.Next() || rows.Err() != nil || rows.CommandTag().RowsAffected() != 1 {
			t.Fatal("direct fixture did not append exactly one native row", rows.CommandTag().RowsAffected(), rows.Err())
		}
	}
	type fixture struct {
		name    string
		grant   grantRecord
		active  activationRecord
		present bool
		fresh   bool
	}
	var fixtures []fixture
	for index, tenant := range []identity.TenantID{"tenant-dense", "tenant-sparse-0"} {
		grant := storageTestGrant(300001 + uint64(index))
		grant.tenant = tenant
		grant.payload = bytes.Repeat([]byte{9}, 2048)
		grant.expiresAt = grant.requestedAt.Add(10 * time.Minute)
		row := activationStorageTestRow(t, grant, storageTestApproval(grant))
		row.commandID = identity.CommandID(storageTestGrant(400001 + uint64(index)).id)
		row.approvalID, row.approver, row.approverVersion, row.approverAuthorityVersion = "", "", 0, 0
		row.policy = m24Must(impersonation.NewPolicyWithoutApproval("policy", ^uint64(0)))
		row.startedAt, row.expiresAt, row.version = grant.requestedAt, grant.expiresAt, 1
		row.derivedDigest.Sum = sha256.Sum256([]byte(grant.id))
		if !validDirectGrantIntent(grant) || !validDirectActivation(row) {
			t.Fatal("invalid exact direct fixture")
		}
		tx := m24Must(pool.Raw().Begin(ctx))
		func() {
			defer func() { _ = tx.Rollback(ctx) }()
			appendOne(tx, directIntentInsertSQL, grantInsertArgs(grant))
			appendOne(tx, directActivationInsertSQL, directActivationInsertArgs(row))
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit exact direct fixture", err)
			}
		}()
		fixtures = append(fixtures, fixture{string(tenant) + "/active", grant, row, true, false})

		missing := grant
		missing.id = storageTestGrant(500001 + uint64(index)).id
		missingRow := row
		missingRow.grantID = missing.id
		missingRow.commandID = identity.CommandID(storageTestGrant(700001 + uint64(index)).id)
		missingRow.derivedDigest.Sum = sha256.Sum256([]byte(missing.id))
		fixtures = append(fixtures, fixture{string(tenant) + "/missing-grant", missing, missingRow, false, true})
	}
	missingTenant := fixtures[0]
	missingTenant.name, missingTenant.present = "missing-tenant", false
	missingTenant.grant.tenant, missingTenant.active.tenant = "tenant-missing", "tenant-missing"
	fixtures = append(fixtures, missingTenant)
	m24Exec(t, ctx, pool, `ANALYZE identity_impersonation.grants; ANALYZE identity_impersonation.approvals;
 ANALYZE identity_impersonation.active_grants; ANALYZE identity_impersonation.denials`)
	var columns, indexes string
	var grants, approvals, activations, denials int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT string_agg(table_name||'.'||column_name||':'||udt_name,', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_impersonation'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity_impersonation'),
 (SELECT count(*) FROM identity_impersonation.grants),(SELECT count(*) FROM identity_impersonation.approvals),
 (SELECT count(*) FROM identity_impersonation.active_grants),(SELECT count(*) FROM identity_impersonation.denials)`).
		Scan(&columns, &indexes, &grants, &approvals, &activations, &denials); err != nil || grants != 20002 || approvals != 15000 || activations != 10002 || denials != 2500 {
		t.Fatal("inspect migrated direct query corpus", grants, approvals, activations, denials, err)
	}
	t.Logf("v1-v12 native history; columns=%s; indexes=%s; grants=%d approvals=%d activations=%d denials=%d; engine/default planner and populated revocation/stop history logged above; 16000 dense background grants and 40 sparse tenants; one exact reviewer-free active/v1 lineage per dense/sparse fixture; synthetic 2KiB envelopes and test ledger IDs are not authenticated credentials", columns, indexes, grants, approvals, activations, denials)

	for _, item := range fixtures {
		t.Run(item.name, func(t *testing.T) {
			grant, row := item.grant, item.active
			key := []any{string(grant.tenant), string(grant.id)}
			activeKey := []any{string(row.tenant), strconv.FormatUint(uint64(row.derivedDigest.KeyVersion), 10), row.derivedDigest.Sum[:]}
			_, recoveryArgs, err := activationRecoveryQuery(activationStorageBinding(row))
			if err != nil {
				t.Fatal("bind exact direct recovery", err)
			}
			competitorArgs := append([]any(nil), recoveryArgs...)
			competitorArgs[2] = string(storageTestGrant(600001).id)
			revokeArgs := append(revocationActiveArgs(grant), row.startedAt.Add(time.Minute), string(storageTestGrant(600002).id))
			startCommandArgs := append([]any(nil), revokeArgs...)
			startCommandArgs[6] = string(row.commandID)
			count := func(present bool) int64 {
				if present {
					return 1
				}
				return 0
			}
			for _, operation := range []struct {
				name, kind, sql string
				args            []any
				want            int64
			}{
				{"intent-insert", "intent", directIntentInsertSQL, grantInsertArgs(grant), count(!item.present)},
				{"activation-insert", "activation-insert", directActivationInsertSQL, directActivationInsertArgs(row), count(item.fresh)},
				{"activation-read", "activation", directActivationSelectSQL, activeKey, count(item.present)},
				{"grant-read", "grant", directGrantSelectSQL, key, count(item.present)},
				{"grant-lock", "grant", directGrantSelectSQL + " FOR UPDATE", key, count(item.present)},
				{"start-recovery", "recovery", directStartRecoverySQL, recoveryArgs, count(item.present)},
				{"start-recovery-competitor", "recovery", directStartRecoverySQL, competitorArgs, 0},
				{"revocable-version", "version", directRevocableVersionSQL, key, count(item.present)},
				{"revoke-active-cas", "revoke", directRevocationActiveSQL, revokeArgs, count(item.present)},
				{"revoke-reject-start-command", "revoke", directRevocationActiveSQL, startCommandArgs, 0},
				{"quorum-snapshot", "quorum", directQuorumSnapshotSQL, key, count(item.present)},
				{"direct-v1-stop-cas", "stop", configurableStopActiveSQL, append(stopActiveArgs(row), int16(1)), count(item.present)},
				{"direct-v1-stop-stale", "stop", configurableStopActiveSQL, append(stopActiveArgs(row), int16(2)), 0},
			} {
				t.Run(operation.name, func(t *testing.T) {
					var types []string
					for index, arg := range operation.args {
						types = append(types, fmt.Sprintf("$%d=%T", index+1, arg))
					}
					t.Logf("exact SQL=%s; native binary scalar bindings=%s", operation.sql, strings.Join(types, ", "))
					write := operation.kind == "intent" || operation.kind == "activation-insert" || operation.kind == "revoke" || operation.kind == "stop"
					var timings []time.Duration
					for sample := range 7 {
						tx := m24Must(pool.Raw().Begin(ctx))
						func() {
							defer func() { _ = tx.Rollback(ctx) }()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							if operation.kind == "activation-insert" && item.fresh {
								appendOne(tx, directIntentInsertSQL, grantInsertArgs(grant))
							}
							if sample == 0 {
								rows := revocationNativeQuery(t, ctx, tx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+operation.sql, operation.args)
								defer rows.Close()
								var raw []byte
								if !rows.Next() {
									t.Fatal("missing direct query plan", rows.Err())
								}
								if err := rows.Scan(&raw); err != nil {
									t.Fatal(err)
								}
								if rows.Next() || rows.Err() != nil {
									t.Fatal("unexpected direct plan rows", rows.Err())
								}
								var plans []struct{ Plan impersonationStorageQueryPlan }
								if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
									t.Fatal("decode direct query plan", err)
								}
								assertRevocationPointPlan(t, plans[0].Plan)
								if !write && plans[0].Plan.Rows*plans[0].Plan.Loops != float64(operation.want) {
									t.Fatal("direct plan cardinality changed", operation.want)
								}
								t.Logf("measured plan=%s", raw)
								return
							}
							started := time.Now()
							rows := revocationNativeQuery(t, ctx, tx, operation.sql, operation.args)
							defer rows.Close()
							switch operation.kind {
							case "grant":
								got, err := decodeGrantRecord(ctx, rows, validDirectGrantIntent)
								if operation.want == 0 {
									if !errors.Is(err, impersonation.ErrConflict) {
										t.Fatal("missing direct intent did not conflict", err)
									}
								} else if err != nil || !sameStorageGrant(got, grant) {
									t.Fatal("exact direct intent changed", err)
								}
							case "activation":
								got, err := decodeDirectActivation(ctx, rows)
								if operation.want == 0 {
									if !errors.Is(err, identity.ForbiddenError{}) {
										t.Fatal("missing direct activation did not deny", err)
									}
								} else if err != nil || !sameActiveAuthority(got, row) {
									t.Fatal("exact reviewer-free activation changed", err)
								}
							case "recovery":
								got, err := decodeGrantEffect(ctx, rows)
								want := kernel.RecoveryNotCommitted
								if operation.want == 1 {
									want = kernel.RecoveryCommitted
								}
								if err != nil || got != want {
									t.Fatal("direct recovery binding changed", got, want, err)
								}
							case "version":
								err := requireRevocableVersion(ctx, rows, 1)
								if operation.want == 0 {
									if !errors.Is(err, impersonation.ErrConflict) {
										t.Fatal("missing direct authority remained revocable", err)
									}
								} else if err != nil {
									t.Fatal("exact direct revocable version changed", err)
								}
							case "quorum":
								got, err := decodeDirectQuorumSnapshot(ctx, rows, grant.id, row.startedAt.Add(time.Minute))
								if operation.want == 0 {
									if !errors.Is(err, identity.ForbiddenError{}) {
										t.Fatal("missing direct snapshot did not deny", err)
									}
								} else if err != nil || got.GrantID != grant.id || got.RequiredApprovals != 0 || len(got.Approvals) != 0 || got.Status != impersonation.StatusActive {
									t.Fatal("direct quorum invented reviews or changed exact status", got, err)
								}
							default:
								if rows.Next() || rows.Err() != nil || rows.CommandTag().RowsAffected() != operation.want {
									t.Fatal("direct append/CAS cardinality changed", rows.CommandTag().RowsAffected(), operation.want, rows.Err())
								}
							}
							elapsed := time.Since(started)
							if write {
								if operation.kind == "intent" {
									got, err := decodeGrantRecord(ctx, revocationNativeQuery(t, ctx, tx, directGrantSelectSQL, key), validDirectGrantIntent)
									if err != nil || !sameStorageGrant(got, grant) {
										t.Fatal("direct intent append lost exact immutable custody", err)
									}
								} else {
									got, err := decodeDirectActivation(ctx, revocationNativeQuery(t, ctx, tx, directActivationSelectSQL, activeKey))
									expected := row
									if operation.want == 1 && operation.kind == "revoke" {
										expected.status, expected.version = impersonation.StatusRevoked, 2
									}
									if operation.want == 1 && operation.kind == "stop" {
										expected.status, expected.version = impersonation.StatusStopped, 2
									}
									present := item.present || operation.kind == "activation-insert" && operation.want == 1
									if present {
										if err != nil || !sameActiveAuthority(got, expected) {
											t.Fatal("direct write changed exact reviewer-free lineage/status/version", err)
										}
									} else if !errors.Is(err, identity.ForbiddenError{}) {
										t.Fatal("failed direct write created active authority", err)
									}
								}
							}
							if sample > 1 {
								timings = append(timings, elapsed)
							}
						}()
					}
					t.Logf("five warm native roundtrip/decode/outcome-check samples=%v; transaction setup, rollback, transaction-local intent seed and post-write lineage checks excluded", timings)
				})
			}
		})
	}
	var retainedGrants, retainedApprovals, retainedActive, retainedDenials int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_impersonation.grants),(SELECT count(*) FROM identity_impersonation.approvals),
 (SELECT count(*) FROM identity_impersonation.active_grants),(SELECT count(*) FROM identity_impersonation.denials)`).
		Scan(&retainedGrants, &retainedApprovals, &retainedActive, &retainedDenials); err != nil || retainedGrants != grants || retainedApprovals != approvals || retainedActive != activations || retainedDenials != denials {
		t.Fatal("direct measurements escaped rollback", retainedGrants, retainedApprovals, retainedActive, retainedDenials, err)
	}
	for _, item := range fixtures {
		if !item.present {
			continue
		}
		got, err := readDirectActivation(ctx, pool, item.active.tenant, item.active.derivedDigest)
		if err != nil || !sameActiveAuthority(got, item.active) {
			t.Fatal("rolled-back direct CAS changed retained active authority", err)
		}
		assertStorageState(t, ctx, pool, item.grant, "requested", 1, 0)
	}
	t.Log("exact new direct query shapes and the reused direct-v1 stop CAS only; native grant lock uses FOR UPDATE, while activation reads have no lock suffix; each relation probe is bounded to one unique-key candidate; insert samples retain their anchor in the same rolled-back transaction, not a separate durable workflow; warm sequential isolated measurements exclude authentication, custody opening, current authorization, native coordinator/reservation/commit and service end-to-end latency, and establish no cold-cache, production-scale or concurrent-load guarantee; native consumer acceptance owns cross-query atomic/recovery outcomes; no predecessor baseline is claimed")
}
