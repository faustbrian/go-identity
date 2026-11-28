//go:build integration

package impersonationpostgres

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestImpersonationConfigurableQuorumStorageQueryEvidence(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installDenialMigrationTestStorage(t, ctx, pool)
	seedRevocationQueryHistory(t, ctx, pool)
	seedSelfStopQueryHistory(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.denials
 (tenant_id,grant_id,command_id,denier_id,requester_id,target_id,request_digest,
 policy_id,policy_version,before_version,after_version,encrypted_payload,denied_at)
 SELECT tenant_id,grant_id,
 translate(rtrim(encode(set_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),0,4),'base64'),'='),'+/','-_'),
 'denier',requester_id,target_id,request_digest,'policy',1,1,2,encrypted_payload,requested_at+interval '1 minute'
 FROM identity_impersonation.grants
 WHERE state='pending_approval' AND get_byte(decode(translate(grant_id,'-_','+/')||'==','base64'),15)%8=5`)
	for _, tenant := range []struct {
		id   string
		base uint64
	}{{"tenant-dense", 0}, {"tenant-sparse-0", 16000}} {
		for _, offset := range []uint64{2, 4} {
			grant := storageTestGrant(tenant.base + offset)
			approval := storageTestApproval(grant)
			key := []any{tenant.id, string(grant.id), string(grant.target), string(approval.commandID), string(approval.approver)}
			for _, operation := range []struct {
				name, query string
				args        []any
				present     bool
			}{
				{"recovery-baseline", grantApprovalRecoverySQL, []any{key[0], key[1], key[3], key[4], key[2]}, true},
				{"exact-verdict", legacyApprovalResultSQL, key, true},
				{"wrong-target", legacyApprovalResultSQL, []any{key[0], key[1], "another-target", key[3], key[4]}, false},
				{"wrong-reviewer", legacyApprovalResultSQL, []any{key[0], key[1], key[2], key[3], "another-approver"}, false},
				{"wrong-command", legacyApprovalResultSQL, []any{key[0], key[1], key[2], string(storageTestGrant(99999).id), key[4]}, false},
				{"missing-tenant", legacyApprovalResultSQL, []any{"tenant-missing", key[1], key[2], key[3], key[4]}, false},
				{"missing-grant", legacyApprovalResultSQL, []any{key[0], string(storageTestGrant(30000).id), key[2], key[3], key[4]}, false},
			} {
				t.Run(fmt.Sprintf("fixed-one/%s/%d/%s", tenant.id, offset, operation.name), func(t *testing.T) {
					var bindings []string
					for index, arg := range operation.args {
						bindings = append(bindings, fmt.Sprintf("$%d=%T", index+1, arg))
					}
					t.Logf("pre-v10 exact SQL=%s; native binary scalar bindings=%s", operation.query, strings.Join(bindings, ", "))
					var timings []time.Duration
					for sample := range 7 {
						tx := m24Must(pool.Raw().Begin(ctx))
						func() {
							defer func() { _ = tx.Rollback(ctx) }()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							if sample == 0 {
								rows := revocationNativeQuery(t, ctx, tx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+operation.query, operation.args)
								defer rows.Close()
								var raw []byte
								if !rows.Next() {
									t.Fatal("missing fixed-one approval result plan", rows.Err())
								}
								if err := rows.Scan(&raw); err != nil {
									t.Fatal(err)
								}
								if rows.Next() || rows.Err() != nil {
									t.Fatal("unexpected fixed-one approval result plan rows", rows.Err())
								}
								var plans []struct{ Plan impersonationStorageQueryPlan }
								if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
									t.Fatal("decode fixed-one approval result plan", err)
								}
								assertRevocationPointPlan(t, plans[0].Plan)
								want := float64(0)
								if operation.present {
									want = 1
								}
								if plans[0].Plan.Rows*plans[0].Plan.Loops != want {
									t.Fatal("fixed-one approval result plan cardinality changed", want)
								}
								t.Logf("measured plan=%s", raw)
								return
							}
							started := time.Now()
							rows := revocationNativeQuery(t, ctx, tx, operation.query, operation.args)
							defer rows.Close()
							if rows.Next() != operation.present {
								t.Fatal("fixed-one approval result scope cardinality changed", operation.present, rows.Err())
							}
							var command, approver, requester string
							var decidedAt time.Time
							var ordinal int16
							var digest []byte
							var recovery int32
							if operation.present {
								if operation.name == "recovery-baseline" {
									if err := rows.Scan(&recovery); err != nil {
										t.Fatal(err)
									}
								} else if err := rows.Scan(&command, &approver, &decidedAt, &ordinal, &requester, &digest); err != nil {
									t.Fatal("legacy result metadata requires no request_version column", err)
								}
							}
							if rows.Next() || rows.Err() != nil {
								t.Fatal("legacy result metadata is not an exact old-schema verdict", rows.Err())
							}
							elapsed := time.Since(started)
							if operation.present && operation.name == "recovery-baseline" && recovery != 1 {
								t.Fatal("fixed-one recovery baseline changed", recovery)
							}
							if operation.present && operation.name != "recovery-baseline" &&
								(command != string(approval.commandID) || approver != string(approval.approver) || !decidedAt.Equal(approval.decidedAt) ||
									ordinal != 1 || requester != string(grant.requester) || !bytes.Equal(digest, grant.digest[:])) {
								t.Fatal("fixed-one approval result metadata changed")
							}
							if sample > 1 {
								timings = append(timings, elapsed)
							}
						}()
					}
					t.Logf("five warm native execution/drain/decode samples=%v; transaction setup, rollback and outcome validation excluded", timings)
				})
			}
		}
	}
	for _, migration := range m24Must((ConfigurableQuorumMigrationSource{}).Load(ctx))[9:] {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
	decisionFor := func(g configurableGrantRecord, ordinal int) approvalRecord {
		t.Helper()
		raw := m24Must(base64.RawURLEncoding.DecodeString(string(g.id)))
		raw[0] = byte(ordinal)
		return approvalRecord{commandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(raw)),
			approver: identity.UserID(fmt.Sprintf("approver-%02d", ordinal)), payload: g.payload,
			decidedAt: g.requestedAt.Add(time.Duration(ordinal) * time.Second)}
	}
	type selectedGrant struct {
		name string
		g    configurableGrantRecord
	}
	var selected []selectedGrant
	for _, tenant := range []identity.TenantID{"tenant-dense", "tenant-sparse-0"} {
		for index, state := range []struct{ required, decisions int }{{2, 0}, {2, 1}, {2, 2}, {32, 31}, {32, 32}} {
			g := configurableGrantRecord{grantRecord: storageTestGrant(100001 + uint64(index)), requiredApprovals: state.required, status: impersonation.StatusPendingApproval}
			g.tenant, g.payload, g.version = tenant, bytes.Repeat([]byte{7}, 2048), uint64(state.decisions+1)
			if state.decisions == state.required {
				g.status = impersonation.StatusApproved
			}
			m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,required_approvals,version,state)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, append(grantInsertArgs(g.grantRecord), int16(g.requiredApprovals), int16(g.version), string(g.status))...)
			for ordinal := 1; ordinal <= state.decisions; ordinal++ {
				a := decisionFor(g, ordinal)
				m24Exec(t, ctx, pool, `INSERT INTO identity_impersonation.approvals
 (tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,request_version)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, string(g.tenant), string(g.id), string(a.commandID),
					string(g.requester), string(g.target), g.digest[:], string(a.approver), a.payload, a.decidedAt, int16(ordinal))
			}
			selected = append(selected, selectedGrant{fmt.Sprintf("%s/required-%d/decisions-%d", tenant, state.required, state.decisions), g})
		}
	}
	m24Exec(t, ctx, pool, `ANALYZE identity_impersonation.grants; ANALYZE identity_impersonation.approvals; ANALYZE identity_impersonation.denials`)
	var columns, indexes, distribution string
	var grants, approvals, denials int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT string_agg(table_name||'.'||column_name||':'||udt_name,', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_impersonation' AND table_name IN ('grants','approvals')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity_impersonation'),
 (SELECT string_agg(required_approvals||':'||n,', ' ORDER BY required_approvals)
 FROM (SELECT required_approvals,count(*) n FROM identity_impersonation.grants GROUP BY required_approvals) counts),
 (SELECT count(*) FROM identity_impersonation.grants),(SELECT count(*) FROM identity_impersonation.approvals),
 (SELECT count(*) FROM identity_impersonation.denials)`).
		Scan(&columns, &indexes, &distribution, &grants, &approvals, &denials); err != nil || grants != 20010 || approvals != 15132 || denials != 2500 {
		t.Fatal("inspect migrated configurable quorum query fixture", grants, approvals, denials, err)
	}
	t.Logf("v1-v10 native history; columns=%s; indexes=%s; threshold:grant-count=%s; grants=%d approvals=%d denials=%d; inherited engine/planner, 16000 dense background grants, 40 sparse tenants and populated active/revoked/stopped markers logged above; selected requests/decisions have synthetic 2KiB envelopes", columns, indexes, distribution, grants, approvals, denials)
	missing := selected[0].g
	missing.tenant = "tenant-missing"
	selected = append(selected, selectedGrant{"missing-tenant", missing})
	missing = selected[0].g
	missing.id = storageTestGrant(30000).id
	selected = append(selected, selectedGrant{"missing-grant", missing})

	for _, item := range selected {
		t.Run(item.name, func(t *testing.T) {
			g := item.g
			present := !strings.HasPrefix(item.name, "missing-")
			key := []any{string(g.tenant), string(g.id)}
			wantGrant, wantSnapshot, wantRecovery := int64(0), int64(0), int64(0)
			if present {
				wantGrant, wantSnapshot = 1, max(1, int64(g.version)-1)
				if g.version > 1 {
					wantRecovery = 1
				}
			}
			next := decisionFor(g, int(g.version))
			approvalArgs := append(grantApprovalArgs(g.grantRecord, next), int16(g.version), int16(g.requiredApprovals), g.payload)
			first := decisionFor(g, 1)
			recoveryArgs := []any{string(g.tenant), string(g.id), string(first.commandID), string(first.approver), string(g.target), int16(1), int16(g.requiredApprovals)}
			prefixArgs := []any{string(g.tenant), string(g.id), string(g.target), int16(1)}
			historicalPrefixArgs := append([]any(nil), prefixArgs...)
			historicalPrefixArgs[3] = int16(max(1, g.version-1))
			wantPrefix := int64(0)
			if present {
				wantPrefix = int64(g.version) - 1
			}
			type queryCase struct {
				name, kind, query string
				args              []any
				want              int64
			}
			insertCount, approvalCount := int64(1), int64(0)
			if present {
				insertCount = 0
				if g.status == impersonation.StatusPendingApproval {
					approvalCount = 1
				}
			}
			operations := []queryCase{
				{"observe", "grant", configurableGrantSelectSQL, key, wantGrant},
				{"lock", "grant", configurableGrantSelectSQL + " FOR UPDATE OF g", key, wantGrant},
				{"snapshot", "snapshot", configurableQuorumSnapshotSQL, key, wantSnapshot},
				{"insert-fresh-or-conflict", "write", configurableGrantInsertSQL, append(grantInsertArgs(g.grantRecord), int16(g.requiredApprovals)), insertCount},
				{"approval-cas", "write", configurableGrantApproveSQL, approvalArgs, approvalCount},
				{"recover-original-first-ordinal", "recovery", configurableApprovalRecoverySQL, recoveryArgs, wantRecovery},
				{"result-prefix-original-first-verdict", "approval-result", approvalResultPrefixSQL, prefixArgs, wantRecovery},
				{"result-prefix-historical-ordinal", "approval-result", approvalResultPrefixSQL, historicalPrefixArgs, wantPrefix},
			}
			if present && (wantPrefix == 2 || wantPrefix == 32) {
				anchorArgs := []any{string(g.tenant), string(g.id), string(g.target), string(first.commandID), string(first.approver)}
				wrongAnchorActor := append([]any(nil), anchorArgs...)
				wrongAnchorActor[4] = "another-approver"
				wrongAnchorTarget := append([]any(nil), anchorArgs...)
				wrongAnchorTarget[2] = "another-target"
				wrongAnchorCommand := append([]any(nil), anchorArgs...)
				wrongAnchorCommand[3] = string(storageTestGrant(99999).id)
				operations = append(operations,
					queryCase{"result-anchor-exact-reviewer", "approval-result", legacyApprovalResultSQL, anchorArgs, 1},
					queryCase{"result-anchor-wrong-actor", "approval-result", legacyApprovalResultSQL, wrongAnchorActor, 0},
					queryCase{"result-anchor-wrong-target", "approval-result", legacyApprovalResultSQL, wrongAnchorTarget, 0},
					queryCase{"result-anchor-wrong-command", "approval-result", legacyApprovalResultSQL, wrongAnchorCommand, 0})
			}
			wrongPrefixTarget := append([]any(nil), historicalPrefixArgs...)
			wrongPrefixTarget[2] = "another-target"
			operations = append(operations,
				queryCase{"result-prefix-wrong-target", "approval-result", approvalResultPrefixSQL, wrongPrefixTarget, 0})
			stale := append([]any(nil), approvalArgs...)
			stale[11] = int16(g.version - 1)
			wrongOrdinal := append([]any(nil), recoveryArgs...)
			wrongOrdinal[5] = int16(2)
			operations = append(operations,
				queryCase{"approval-stale-cas", "write", configurableGrantApproveSQL, stale, 0},
				queryCase{"recover-wrong-ordinal", "recovery", configurableApprovalRecoverySQL, wrongOrdinal, 0})
			if present && g.version > 1 {
				duplicate := append([]any(nil), approvalArgs...)
				duplicate[8] = string(first.approver)
				operations = append(operations, queryCase{"approval-duplicate-reviewer", "write", configurableGrantApproveSQL, duplicate, 0})
				duplicateCommand := append([]any(nil), approvalArgs...)
				duplicateCommand[10] = string(first.commandID)
				operations = append(operations, queryCase{"approval-duplicate-command", "write", configurableGrantApproveSQL, duplicateCommand, 0})
			}
			for _, operation := range operations {
				t.Run(operation.name, func(t *testing.T) {
					var bindings []string
					for index, arg := range operation.args {
						bindings = append(bindings, fmt.Sprintf("$%d=%T", index+1, arg))
					}
					t.Logf("exact SQL=%s; native binary scalar bindings=%s", operation.query, strings.Join(bindings, ", "))
					var timings []time.Duration
					for sample := range 7 {
						tx := m24Must(pool.Raw().Begin(ctx))
						func() {
							defer func() { _ = tx.Rollback(ctx) }()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							if sample == 0 {
								rows := revocationNativeQuery(t, ctx, tx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+operation.query, operation.args)
								defer rows.Close()
								var raw []byte
								if !rows.Next() {
									t.Fatal("missing exact configurable query plan", rows.Err())
								}
								if err := rows.Scan(&raw); err != nil {
									t.Fatal("scan exact configurable query plan", err)
								}
								if rows.Next() || rows.Err() != nil {
									t.Fatal("unexpected configurable query plan rows", rows.Err())
								}
								var plans []struct{ Plan impersonationStorageQueryPlan }
								if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
									t.Fatal("decode configurable query plan", err)
								}
								assertConfigurableQuorumQueryPlan(t, plans[0].Plan)
								if operation.kind != "write" && plans[0].Plan.Rows*plans[0].Plan.Loops != float64(operation.want) {
									t.Fatal("measured configurable result cardinality", plans[0].Plan.Rows, plans[0].Plan.Loops, operation.want)
								}
								t.Logf("measured plan=%s", raw)
								return
							}
							started := time.Now()
							rows := revocationNativeQuery(t, ctx, tx, operation.query, operation.args)
							defer rows.Close()
							var elapsed time.Duration
							switch operation.kind {
							case "grant":
								got, err := decodeConfigurableGrant(ctx, rows, g.tenant, g.id)
								elapsed = time.Since(started)
								if operation.want == 0 {
									if !errors.Is(err, impersonation.ErrConflict) {
										t.Fatal("missing configurable grant lost its conflict", err)
									}
								} else if err != nil || !sameGrant(got.grantRecord, g.grantRecord) || got.requiredApprovals != g.requiredApprovals || got.status != g.status {
									t.Fatal("exact configurable grant projection changed", err)
								}
							case "snapshot":
								got, err := decodeConfigurableQuorumSnapshot(ctx, rows, g.id, g.requestedAt.Add(time.Minute))
								elapsed = time.Since(started)
								if operation.want == 0 {
									if !errors.Is(err, identity.ForbiddenError{}) {
										t.Fatal("missing snapshot lost its forbidden result", err)
									}
								} else {
									if err != nil || got.GrantID != g.id || got.RequiredApprovals != g.requiredApprovals || got.Status != g.status || got.version != g.version || len(got.Approvals) != int(g.version)-1 {
										t.Fatal("bounded snapshot lost the exact quorum or decisions", err)
									}
									for ordinal, approval := range got.Approvals {
										a := decisionFor(g, ordinal+1)
										if approval.ApproverID != a.approver || !approval.DecidedAt.Equal(a.decidedAt) {
											t.Fatal("snapshot changed decision order, reviewer or time")
										}
									}
								}
							case "recovery":
								got, err := decodeGrantEffect(ctx, rows)
								elapsed = time.Since(started)
								want := kernel.RecoveryNotCommitted
								if operation.want == 1 {
									want = kernel.RecoveryCommitted
								}
								if err != nil || got != want {
									t.Fatal("original ordinal recovery classification changed", got, want, err)
								}
							case "approval-result":
								type verdict struct {
									command, approver, requester string
									decidedAt                    time.Time
									ordinal                      int16
									digest                       []byte
								}
								var verdicts []verdict
								for rows.Next() {
									var got verdict
									if err := rows.Scan(&got.command, &got.approver, &got.decidedAt, &got.ordinal, &got.requester, &got.digest); err != nil {
										t.Fatal("decode exact approval result metadata", err)
									}
									verdicts = append(verdicts, got)
									if len(verdicts) > 32 {
										t.Fatal("approval result exceeded bounded decision history")
									}
								}
								elapsed = time.Since(started)
								if rows.Err() != nil || int64(len(verdicts)) != operation.want {
									t.Fatal("exact selected approval verdict cardinality changed", len(verdicts), operation.want, rows.Err())
								}
								for index, got := range verdicts {
									a := decisionFor(g, index+1)
									if got.command != string(a.commandID) || got.approver != string(a.approver) || !got.decidedAt.Equal(a.decidedAt) ||
										got.ordinal != int16(index+1) || got.requester != string(g.requester) || !bytes.Equal(got.digest, g.digest[:]) {
										t.Fatal("approval result changed selected command, reviewer, time, ordinal or original request binding")
									}
								}
							case "write":
								for rows.Next() {
									t.Fatal("write unexpectedly returned a row")
								}
								elapsed = time.Since(started)
								if rows.Err() != nil || rows.CommandTag().RowsAffected() != operation.want {
									t.Fatal("configurable write cardinality changed", rows.CommandTag().RowsAffected(), operation.want, rows.Err())
								}
								afterRows := revocationNativeQuery(t, ctx, tx, configurableGrantSelectSQL, key)
								after, err := decodeConfigurableGrant(ctx, afterRows, g.tenant, g.id)
								if !present && operation.want == 0 {
									if !errors.Is(err, impersonation.ErrConflict) {
										t.Fatal("failed CAS created a missing grant", err)
									}
									break
								}
								wantVersion, wantStatus := g.version, g.status
								if operation.name == "insert-fresh-or-conflict" && operation.want == 1 {
									wantVersion, wantStatus = 1, impersonation.StatusPendingApproval
								} else if operation.name == "approval-cas" && operation.want == 1 {
									wantVersion++
									if wantVersion == uint64(g.requiredApprovals)+1 {
										wantStatus = impersonation.StatusApproved
									}
								}
								expected := g.grantRecord
								expected.version = wantVersion
								if err != nil || !sameGrant(after.grantRecord, expected) || after.status != wantStatus || after.requiredApprovals != g.requiredApprovals {
									t.Fatal("write split the exact grant, ordinal history or threshold transition", err)
								}
								if operation.name == "approval-cas" && operation.want == 1 {
									var ordinal int16
									var reviewer string
									var decidedAt time.Time
									var payload []byte
									if err := tx.QueryRow(ctx, `SELECT request_version,approver_id,decided_at,encrypted_payload
 FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND command_id=$3`, string(g.tenant), string(g.id), string(next.commandID)).
										Scan(&ordinal, &reviewer, &decidedAt, &payload); err != nil || ordinal != int16(g.version) || reviewer != string(next.approver) || !decidedAt.Equal(next.decidedAt) || !bytes.Equal(payload, next.payload) {
										t.Fatal("CAS append lost its exact command, reviewer, ordinal, decision time or envelope", err)
									}
								}
							}
							if sample > 1 {
								timings = append(timings, elapsed)
							}
						}()
					}
					t.Logf("five warm native execution/drain/decode samples=%v; transaction setup, rollback and outcome validation excluded", timings)
				})
			}
		})
	}
	var retainedGrants, retainedApprovals int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_impersonation.grants),
 (SELECT count(*) FROM identity_impersonation.approvals)`).Scan(&retainedGrants, &retainedApprovals); err != nil || retainedGrants != grants || retainedApprovals != approvals {
		t.Fatal("measured writes escaped rollback", retainedGrants, retainedApprovals, err)
	}
	t.Log("legacy exact-verdict metadata and its recovery baseline are measured before v10 on true fixed-one approved/revoked originals with a one-candidate bound; the same exact-reviewer anchor is also measured on migrated two/max32-decision histories with one output and indexed work capped at 32 candidates; configurable result metadata compares the existing recovery lookup and quorum snapshot with one target-scoped ordered historical prefix of at most 32 decisions; ordinal 1 remains one verdict after later decisions and max32 remains bounded; other new configurable queries have no predecessor baseline: PrepareApproval observes once; fresh Execute revalidates/locks then uses one CAS+append; recovery reconciles the original ordinal; samples exclude authentication, current authorization, coordinator reservation, commit, pool acquisition and service end-to-end latency; synthetic retained fixture/default planner/sequential warm samples establish no production-scale, cold-cache or concurrent-load guarantee")
}

func assertConfigurableQuorumQueryPlan(t *testing.T, plan impersonationStorageQueryPlan) {
	t.Helper()
	if plan.Relation != "" && plan.Node != "ModifyTable" {
		bound := float64(1)
		if plan.Relation == "approvals" || plan.Relation == "active_grants" || plan.Relation == "denials" || plan.Relation == "revocations" || plan.Relation == "stops" {
			bound = 32
		}
		if plan.Node == "Seq Scan" || (plan.Rows+plan.Removed)*plan.Loops > bound {
			t.Fatal("configurable query exceeded its exact-grant or bounded-history work", plan.Relation, plan.Node, plan.Index, plan.Rows, plan.Loops, plan.Removed, bound)
		}
	}
	for _, child := range plan.Plans {
		assertConfigurableQuorumQueryPlan(t, child)
	}
}
