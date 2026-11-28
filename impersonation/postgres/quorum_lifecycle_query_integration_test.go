//go:build integration

package impersonationpostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
)

func TestImpersonationConfigurableQuorumLifecycleQueryEvidence(t *testing.T) {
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
	for _, migration := range m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))[9:] {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
	seedNative := func(query string, args []any) {
		t.Helper()
		tx := m24Must(pool.Raw().Begin(ctx))
		defer func() { _ = tx.Rollback(ctx) }()
		rows := revocationNativeQuery(t, ctx, tx, query, args)
		defer rows.Close()
		for rows.Next() {
			t.Fatal("native lifecycle seed unexpectedly returned a row")
		}
		if rows.Err() != nil || rows.CommandTag().RowsAffected() != 1 {
			t.Fatal("native lifecycle seed did not append exactly one row", rows.CommandTag().RowsAffected(), rows.Err())
		}
		rows.Close()
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit native lifecycle seed", err)
		}
	}
	commandFor := func(g configurableGrantRecord, kind byte) identity.CommandID {
		raw := m24Must(base64.RawURLEncoding.DecodeString(string(g.id)))
		raw[0] = kind
		return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
	}
	decisionFor := func(g configurableGrantRecord, ordinal int) approvalRecord {
		return approvalRecord{commandID: commandFor(g, byte(ordinal)), approver: identity.UserID(fmt.Sprintf("reviewer-%02d", ordinal)),
			payload: g.payload, decidedAt: g.requestedAt.Add(time.Duration(ordinal) * time.Second)}
	}
	type fixture struct {
		name                    string
		g                       configurableGrantRecord
		row                     activationRecord
		present, active, denied bool
	}
	var fixtures []fixture
	for _, tenant := range []identity.TenantID{"tenant-dense", "tenant-sparse-0"} {
		for index, state := range []struct {
			name            string
			required, count int
			active, denied  bool
		}{{"pending", 2, 1, false, false}, {"approved", 2, 2, false, false}, {"active", 2, 2, true, false},
			{"denied", 2, 1, false, true}, {"maximum-active", 32, 32, true, false}} {
			g := configurableGrantRecord{grantRecord: storageTestGrant(200001 + uint64(index)), requiredApprovals: state.required, status: impersonation.StatusPendingApproval}
			g.tenant, g.version, g.payload = tenant, uint64(state.count+1), bytes.Repeat([]byte{9}, 2048)
			g.requestedAt = time.Now().UTC().Truncate(time.Microsecond)
			g.expiresAt = g.requestedAt.Add(impersonation.ApprovalLifetime)
			if state.count == state.required {
				g.status = impersonation.StatusApproved
			}
			m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,required_approvals,version,state)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, append(grantInsertArgs(g.grantRecord), int16(g.requiredApprovals), int16(g.version), string(g.status))...)
			for ordinal := 1; ordinal <= state.count; ordinal++ {
				a := decisionFor(g, ordinal)
				m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,request_version)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, string(g.tenant), string(g.id), string(a.commandID),
					string(g.requester), string(g.target), g.digest[:], string(a.approver), a.payload, a.decidedAt, int16(ordinal))
			}
			row := activationStorageTestRow(t, g.grantRecord, decisionFor(g, g.requiredApprovals))
			row.commandID, row.version = commandFor(g, 64), uint64(g.requiredApprovals)+2
			row.policy = m24Must(impersonation.NewPolicyWithQuorum("policy", ^uint64(0), g.requiredApprovals))
			row.derivedDigest.Sum = sha256.Sum256([]byte(g.id))
			if state.active {
				seedNative(configurableActivationInsertSQL, append(activationInsertArgs(row), int16(g.requiredApprovals), int16(row.version)))
			}
			if state.denied {
				binding := storageRecoveryBinding(g.grantRecord, denyAction, commandFor(g, 65), "denier")
				binding.PolicyID, binding.PolicyVersion = "policy", ^uint64(0)
				seedNative(configurableDenialInsertSQL,
					configurableDenialInsertArgs(g.grantRecord, binding, denialIntent{before: g.version, payload: g.payload}, g.requiredApprovals, g.requestedAt.Add(time.Minute)))
			}
			fixtures = append(fixtures, fixture{string(tenant) + "/" + state.name, g, row, true, state.active, state.denied})
		}
	}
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
		Scan(&columns, &indexes, &grants, &approvals, &activations, &denials); err != nil || grants != 20010 || approvals != 15076 || activations != 10004 || denials != 2502 {
		t.Fatal("inspect migrated lifecycle query corpus", grants, approvals, activations, denials, err)
	}
	t.Logf("v1-v11 native history; columns=%s; indexes=%s; grants=%d approvals=%d activations=%d denials=%d; inherited engine/default planner and populated revocation/stop history logged above; 16000 dense background grants and 40 sparse tenants; selected threshold-two and maximum-32 lineage uses synthetic 2KiB envelopes and test ledger IDs, not authenticated credentials", columns, indexes, grants, approvals, activations, denials)
	missing := fixtures[2]
	missing.name, missing.present, missing.active = "missing-tenant", false, false
	missing.g.tenant, missing.row.tenant = "tenant-missing", "tenant-missing"
	fixtures = append(fixtures, missing)

	for _, item := range fixtures {
		t.Run(item.name, func(t *testing.T) {
			g, row := item.g, item.row
			key := []any{string(g.tenant), string(g.id)}
			activeKey := []any{string(row.tenant), strconv.FormatUint(uint64(row.derivedDigest.KeyVersion), 10), row.derivedDigest.Sum[:]}
			binding := storageRecoveryBinding(g.grantRecord, denyAction, commandFor(g, 65), "denier")
			binding.PolicyID, binding.PolicyVersion = "policy", ^uint64(0)
			at := g.requestedAt.Add(time.Minute)
			pending := item.present && g.status == impersonation.StatusPendingApproval && !item.denied
			count := func(yes bool) int64 {
				if yes {
					return 1
				}
				return 0
			}
			type queryCase struct {
				name, kind, sql string
				args            []any
				want            int64
			}
			operations := []queryCase{
				{"activation-read", "activation", configurableActivationSelectSQL, activeKey, count(item.active)},
				{"activation-insert", "write", configurableActivationInsertSQL, append(activationInsertArgs(row), int16(g.requiredApprovals), int16(row.version)), count(item.present && !item.active && g.status == impersonation.StatusApproved)},
				{"stop-active-cas", "write", configurableStopActiveSQL, append(stopActiveArgs(row), int16(row.version)), count(item.active)},
				{"denial-pending", "flag", configurableDenialPendingSQL, configurableDenialPendingArgs(binding, g.version, g.requiredApprovals), count(pending)},
				{"denial-insert", "write", configurableDenialInsertSQL, configurableDenialInsertArgs(g.grantRecord, binding, denialIntent{before: g.version, payload: g.payload}, g.requiredApprovals, at), count(pending)},
				{"denial-recovery", "flag", configurableDenialRecoverySQL, append(denialRecoveryArgs(binding), int16(g.version)), count(item.denied)},
				{"recovery-quorum", "quorum", configurableRecoveryQuorumSQL, append(key, string(g.target)), count(item.present)},
				{"revocable-version", "version", configurableRevocableVersionSQL, configurableRevocableArgs(g), count(item.present && !item.denied)},
				{"revoke-active-cas", "write", configurableRevocationActiveSQL, append(revocationActiveArgs(g.grantRecord), int16(row.version), int16(g.requiredApprovals), at), count(item.active)},
			}
			if g.status == impersonation.StatusApproved {
				want := int64(0)
				if item.present {
					want = int64(g.requiredApprovals)
				}
				operations = append(operations, queryCase{"retained-approvals", "retained", configurableRetainedApprovalsSQL, key, want})
			}
			if item.active {
				operations = append(operations, queryCase{"stop-stale-version", "write", configurableStopActiveSQL, append(stopActiveArgs(row), int16(row.version-1)), 0})
			}
			for _, operation := range operations {
				t.Run(operation.name, func(t *testing.T) {
					var types []string
					for index, arg := range operation.args {
						types = append(types, fmt.Sprintf("$%d=%T", index+1, arg))
					}
					t.Logf("exact SQL=%s; native binary scalar bindings=%s", operation.sql, strings.Join(types, ", "))
					var timings []time.Duration
					for sample := range 7 {
						tx := m24Must(pool.Raw().Begin(ctx))
						func() {
							defer func() { _ = tx.Rollback(ctx) }()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							if sample == 0 {
								rows := revocationNativeQuery(t, ctx, tx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+operation.sql, operation.args)
								defer rows.Close()
								var raw []byte
								if !rows.Next() {
									t.Fatal("missing lifecycle query plan", rows.Err())
								}
								if err := rows.Scan(&raw); err != nil {
									t.Fatal(err)
								}
								if rows.Next() || rows.Err() != nil {
									t.Fatal("unexpected lifecycle plan rows", rows.Err())
								}
								var plans []struct{ Plan impersonationStorageQueryPlan }
								if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
									t.Fatal("decode lifecycle query plan", err)
								}
								assertConfigurableQuorumQueryPlan(t, plans[0].Plan)
								if operation.kind != "write" && plans[0].Plan.Rows*plans[0].Plan.Loops != float64(operation.want) {
									t.Fatal("lifecycle plan cardinality changed", operation.want)
								}
								t.Logf("measured plan=%s", raw)
								return
							}
							started := time.Now()
							rows := revocationNativeQuery(t, ctx, tx, operation.sql, operation.args)
							defer rows.Close()
							switch operation.kind {
							case "activation":
								got, err := decodeConfigurableActivation(ctx, rows)
								if operation.want == 0 {
									if !errors.Is(err, identity.ForbiddenError{}) {
										t.Fatal("missing active lineage did not deny", err)
									}
								} else if err != nil || !sameActiveAuthority(got, row) {
									t.Fatal("exact active lineage changed", err)
								}
							case "retained":
								got, err := decodeConfigurableRetainedApprovals(ctx, rows, g)
								if operation.want == 0 {
									if !errors.Is(err, identity.UnavailableError{}) {
										t.Fatal("missing retained quorum did not fail closed", err)
									}
								} else {
									if err != nil || len(got) != g.requiredApprovals {
										t.Fatal("retained quorum lost an ordinal", err)
									}
									for ordinal, a := range got {
										if !sameRetainedReviews([]approvalRecord{a}, []approvalRecord{decisionFor(g, ordinal+1)}) {
											t.Fatal("retained ordinal binding changed")
										}
									}
								}
							case "version":
								version := g.version
								if item.active {
									version = row.version
								}
								err := requireConfigurableRevocableVersion(ctx, rows, version, g.requiredApprovals)
								if operation.want == 0 {
									if !errors.Is(err, impersonation.ErrConflict) {
										t.Fatal("terminal or missing grant remained revocable", err)
									}
								} else if err != nil {
									t.Fatal("exact revocable version changed", err)
								}
							case "quorum":
								got, err := decodeConfigurableRecoveryQuorum(ctx, rows)
								if operation.want == 0 {
									if !errors.Is(err, identity.UnavailableError{}) || got != 0 {
										t.Fatal("missing immutable quorum did not fail closed", got, err)
									}
								} else if err != nil || got != g.requiredApprovals {
									t.Fatal("immutable recovery quorum changed", got, err)
								}
							case "flag":
								got, err := decodeGrantEffect(ctx, rows)
								want := kernel.RecoveryNotCommitted
								if operation.want == 1 {
									want = kernel.RecoveryCommitted
								}
								if err != nil || got != want {
									t.Fatal("pending/recovery point predicate changed", got, want, err)
								}
							case "write":
								for rows.Next() {
									t.Fatal("lifecycle write unexpectedly returned rows")
								}
								if rows.Err() != nil || rows.CommandTag().RowsAffected() != operation.want {
									t.Fatal("lifecycle CAS/append cardinality changed", rows.CommandTag().RowsAffected(), operation.want, rows.Err())
								}
							}
							elapsed := time.Since(started)
							if operation.kind == "write" {
								if operation.name == "denial-insert" {
									got, err := decodeGrantEffect(ctx, revocationNativeQuery(t, ctx, tx, configurableDenialRecoverySQL, append(denialRecoveryArgs(binding), int16(g.version))))
									want := kernel.RecoveryNotCommitted
									if item.denied || operation.want == 1 {
										want = kernel.RecoveryCommitted
									}
									if err != nil || got != want {
										t.Fatal("denial append lost exact original predecessor/binding", err)
									}
								} else {
									got, err := decodeConfigurableActivation(ctx, revocationNativeQuery(t, ctx, tx, configurableActivationSelectSQL, activeKey))
									expected := row
									if operation.want == 1 && operation.name == "stop-active-cas" {
										expected.status, expected.version = impersonation.StatusStopped, row.version+1
									}
									if operation.want == 1 && operation.name == "revoke-active-cas" {
										expected.status, expected.version = impersonation.StatusRevoked, row.version+1
									}
									present := item.active || operation.name == "activation-insert" && operation.want == 1
									if present {
										if err != nil || !sameActiveAuthority(got, expected) {
											t.Fatal("lifecycle write changed exact active identity/version", err)
										}
									} else if !errors.Is(err, identity.ForbiddenError{}) {
										t.Fatal("failed lifecycle write created active lineage", err)
									}
								}
							}
							if sample > 1 {
								timings = append(timings, elapsed)
							}
						}()
					}
					t.Logf("five warm native roundtrip/decode/outcome-check samples=%v; transaction setup, rollback and post-write lineage checks excluded", timings)
				})
			}
		})
	}
	var retainedGrants, retainedApprovals, retainedActive, retainedDenials int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_impersonation.grants),(SELECT count(*) FROM identity_impersonation.approvals),
 (SELECT count(*) FROM identity_impersonation.active_grants),(SELECT count(*) FROM identity_impersonation.denials)`).Scan(&retainedGrants, &retainedApprovals, &retainedActive, &retainedDenials); err != nil || retainedGrants != grants || retainedApprovals != approvals || retainedActive != activations || retainedDenials != denials {
		t.Fatal("lifecycle measurements escaped rollback", err)
	}
	t.Log("exact new lifecycle query shapes only; activation reads use no lock suffix in native callers; retained sets are bounded to 32 ordinals and other joins are unique-key probes; warm sequential isolated samples exclude credential authentication, envelope opening, per-reviewer current authorization, coordinator/reservation/commit and end-to-end service latency, and establish no production-scale, cold-cache or concurrent-load guarantee; native workflow acceptance owns cross-query transaction outcomes and no earlier query baseline is claimed")
}
