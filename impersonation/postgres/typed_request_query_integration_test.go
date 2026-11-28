//go:build integration

package impersonationpostgres

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestImpersonationTypedRequestOriginalQueryEvidence(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	installRevocationStorage(t, ctx, pool)
	seedRevocationQueryHistory(t, ctx, pool)
	for _, item := range []struct {
		name, tenant, requester, target string
		number                          uint64
		baseline, candidate             bool
	}{
		{"dense/pending", "tenant-dense", "requester", "target", 1, true, true},
		{"dense/approved", "tenant-dense", "requester", "target", 2, true, true},
		{"dense/active", "tenant-dense", "requester", "target", 3, true, true},
		{"dense/revoked", "tenant-dense", "requester", "target", 4, true, true},
		{"sparse/pending", "tenant-sparse-0", "requester", "target", 16001, true, true},
		{"sparse/approved", "tenant-sparse-0", "requester", "target", 16002, true, true},
		{"sparse/active", "tenant-sparse-0", "requester", "target", 16003, true, true},
		{"sparse/revoked", "tenant-sparse-0", "requester", "target", 16004, true, true},
		{"wrong-actor", "tenant-dense", "another-requester", "target", 1, true, false},
		{"wrong-target", "tenant-dense", "requester", "another-target", 1, true, false},
		{"wrong-existing-tenant", "tenant-sparse-0", "requester", "target", 1, false, false},
		{"missing-tenant", "tenant-missing", "requester", "target", 1, false, false},
		{"missing-grant", "tenant-dense", "requester", "target", 30000, false, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			grant := storageTestGrant(item.number)
			key := []any{item.tenant, string(grant.id)}
			requestKey := []any{item.tenant, string(grant.id), item.requester, item.target}
			var originalPayload []byte
			for _, operation := range []struct {
				name, sql, header string
				args              []any
				present           bool
			}{
				{"baseline", grantSelectSQL, "tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,version", key, item.baseline},
				{"candidate", grantRequestOriginalSQL, "request_digest,encrypted_payload,requested_at,expires_at", requestKey, item.candidate},
			} {
				t.Run(operation.name, func(t *testing.T) {
					var bindings []string
					for index, arg := range operation.args {
						if _, ok := arg.(string); !ok {
							t.Fatalf("original request binding $%d is not a native Go string: %T", index+1, arg)
						}
						bindings = append(bindings, fmt.Sprintf("$%d=%T", index+1, arg))
					}
					t.Logf("exact SQL=%s; native binary scalar bindings=%s", operation.sql, strings.Join(bindings, ", "))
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
									t.Fatal("missing original request query plan", rows.Err())
								}
								if err := rows.Scan(&raw); err != nil {
									t.Fatal(err)
								}
								if rows.Next() || rows.Err() != nil {
									t.Fatal("unexpected original request query plan rows", rows.Err())
								}
								var plans []struct{ Plan impersonationStorageQueryPlan }
								if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
									t.Fatal("decode original request query plan", err)
								}
								assertRevocationPointPlan(t, plans[0].Plan)
								wantRows := float64(0)
								if operation.present {
									wantRows = 1
								}
								if plans[0].Plan.Rows*plans[0].Plan.Loops != wantRows {
									t.Fatal("original request query plan cardinality changed", plans[0].Plan.Rows, wantRows)
								}
								t.Logf("measured plan=%s", raw)
								return
							}
							started := time.Now()
							rows := revocationNativeQuery(t, ctx, tx, operation.sql, operation.args)
							defer rows.Close()
							var names []string
							for _, field := range rows.FieldDescriptions() {
								names = append(names, field.Name)
							}
							if strings.Join(names, ",") != operation.header {
								t.Fatal("original request projection changed", names, operation.header)
							}
							if rows.Next() != operation.present {
								t.Fatal("original request scope cardinality changed", operation.present, rows.Err())
							}
							if operation.present {
								var digest, payload []byte
								var requestedAt, expiresAt time.Time
								if operation.name == "baseline" {
									var tenant, id, requester, target string
									var version int16
									if err := rows.Scan(&tenant, &id, &requester, &target, &digest, &payload, &requestedAt, &expiresAt, &version); err != nil {
										t.Fatal("read baseline original request", err)
									}
									wantVersion := int16(2)
									if item.number%4 == 1 {
										wantVersion = 1
									}
									if tenant != item.tenant || id != string(grant.id) || requester != "requester" || target != "target" || version != wantVersion {
										t.Fatal("baseline original request identity or lifecycle fixture changed")
									}
									if originalPayload == nil {
										originalPayload = bytes.Clone(payload)
									}
								} else if err := rows.Scan(&digest, &payload, &requestedAt, &expiresAt); err != nil {
									t.Fatal("read candidate original request", err)
								}
								if !bytes.Equal(digest, grant.digest[:]) || !bytes.Equal(payload, originalPayload) || len(payload) != 2048 || !requestedAt.Equal(grant.requestedAt) || !expiresAt.Equal(grant.expiresAt) {
									t.Fatal("exact original request digest, envelope or timestamps changed")
								}
							}
							if rows.Next() || rows.Err() != nil {
								t.Fatal("original request returned an extra row or failed", rows.Err())
							}
							if sample > 1 {
								timings = append(timings, time.Since(started))
							}
						}()
					}
					t.Logf("five warm native roundtrip samples=%v; begin/rollback/setup excluded", timings)
				})
			}
		})
	}
	t.Log("typed Request adds one immutable original-request point read with tenant/grant/actor/target string bindings; baseline and candidate share the populated 20k dense/sparse retained-history fixture and default planner; the four-column projection carries no current state, version or new authority; authentication, receipt validation, envelope opening, authorization and end-to-end latency are excluded; sequential warm samples do not establish production concurrency or scale")
}
