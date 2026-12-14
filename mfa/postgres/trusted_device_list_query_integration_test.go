//go:build integration

package mfapostgres

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/mfa"
)

func TestTrustedDeviceListCompleteBoundariesPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	installTrustedDeviceListRecoveryFixture(t, f)
	_, selected := trustedDeviceListFixtureReader(t, f.pool, "deployment-a", "fixture_session")
	query := mfa.FactorListQuery{TenantID: "tenant-a", UserID: "storage-owner"}
	for count := 0; count <= 101; count++ {
		if count != 0 {
			insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", uint64(count))
		}
		if count != 0 && count != 1 && count != 100 && count != 101 {
			continue
		}
		t.Run(fmt.Sprintf("active-%d", count), func(t *testing.T) {
			out, err := selected.ReadFactors(f.ctx, query)
			if count > 100 {
				if err == nil || !reflect.DeepEqual(out, mfa.FactorListSnapshot{}) {
					t.Fatal("oversized device collection released a partial inventory", err)
				}
				return
			}
			if err != nil || len(out.TrustedDevices) != count || len(out.Factors) != 1 {
				t.Fatal("complete selected device boundary changed", err, len(out.TrustedDevices), count)
			}
		})
	}
}

// Reuse native storage, owner skew and plan oracles. These rows measure the new
// query; only the separately recorded issuer fixture proves genuine issuance.
func TestTrustedDeviceListBoundedQueriesPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	installTrustedDeviceListRecoveryFixture(t, f)
	foreign := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "query-other-owner")
	otherTenant := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "query-other-owner")
	sparse := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-c", "query-sparse-owner")
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "query-other-owner", foreign, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "query-other-owner", otherTenant, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-c", "query-sparse-owner", sparse, "deployment-a", "active", 1)
	historical := trustedDeviceRevokeStoreCommand(t, f, "tenant-a", "identity.mfa.trusted-device-revoke")
	base, selected := trustedDeviceListFixtureReader(t, f.pool, "deployment-a", "fixture_session")
	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	seedTrustedDeviceRevokeQueryLoad(t, f.ctx, tx, historical, time.Now().UTC().Truncate(time.Microsecond))
	seedTrustedDeviceCompletionOwnerLoad(t, f.ctx, tx)
	// Retain the native immutable/FK schema. This terminal command row is only
	// a storage-load fixture, not a forged public command receipt or login.
	if _, err := tx.Exec(f.ctx, `UPDATE identity.commands c SET state='committed',generation=1,attempt=1,lease_owner=c.command_id,lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',result=decode('01','hex'),terminal_at=now()
FROM revoke_query_seed s WHERE c.command_id=s.origin;
ANALYZE identity.commands; ANALYZE identity.users; ANALYZE identity_mfa.factor_authorities;
ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.recovery_sets; ANALYZE identity_mfa.recovery_codes;`); err != nil {
		t.Fatal("populate native command eligibility and refresh query relations", err)
	}
	var engine, columns, indexes string
	var devices, active, terminal, users int
	if err := tx.QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('trusted_devices','totp_factors','recovery_sets','recovery_codes','factor_authorities') OR table_schema='identity' AND table_name IN('users','commands')),
(SELECT string_agg(indexdef,E'\n' ORDER BY schemaname,indexname) FROM pg_indexes WHERE schemaname='identity_mfa' OR schemaname='identity' AND tablename IN('users','commands')),
(SELECT count(*) FROM identity_mfa.trusted_devices),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active'),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='revoked'),
(SELECT count(*) FROM identity.users)`).Scan(&engine, &columns, &indexes, &devices, &active, &terminal, &users); err != nil || devices != 7305 || active != 101 || terminal != 1201 || users < 8192 {
		t.Fatal("unexpected populated inventory context", err, devices, active, terminal, users)
	}
	t.Logf("engine=%s devices=%d selected-active=%d selected-terminal=%d users=%d; columns=%s; indexes=%s", engine, devices, active, terminal, users, columns, indexes)
	t.Log("One statement per native reader call, including factors/recovery/devices. Baseline is the existing factor/recovery statement; candidate adds safe devices. Four same-source pgx samples and EXPLAIN ANALYZE per case. Text arguments are Go strings, as in ReadFactors; explicit binary text OIDs preserve driver binding semantics. No cold-cache, concurrency, authentication/session recheck, commit or production-latency claim.")
	for _, count := range []int{0, 1, 100, 101} {
		t.Run(fmt.Sprintf("selected-%d", count), func(t *testing.T) {
			attempt, err := tx.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer attempt.Rollback(context.Background())
			if _, err := attempt.Exec(f.ctx, `DELETE FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active' AND device_id IN (SELECT device_id FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='active' ORDER BY device_id OFFSET $1)`, count); err != nil {
				t.Fatal(err)
			}
			for _, shape := range []struct {
				name, tenant, user string
				rows, devices      int
			}{
				{"dense", "tenant-a", "storage-owner", 1, count},
				{"sparse", "tenant-c", "query-sparse-owner", 1, 1},
				{"absent-tenant", "missing-tenant", "storage-owner", 0, 0},
				{"empty-owner", "tenant-a", "completion-owner-1", 1, 0},
			} {
				t.Run(shape.name, func(t *testing.T) {
					for _, reader := range []*TOTPListReader{base, selected} {
						args := []any{shape.tenant, shape.user}
						if reader.devices != nil {
							args = append(args, reader.devices.deployment, reader.devices.sessionSchema)
						}
						values, oids, formats := trustedDeviceIssueBinaryBindings(t, args)
						var samples [4]time.Duration
						for sample := range samples {
							started := time.Now()
							result := attempt.Conn().PgConn().ExecParams(f.ctx, reader.query, values, oids, formats, nil).Read()
							samples[sample] = time.Since(started)
							if result.Err != nil || len(result.Rows) != shape.rows {
								t.Fatal("exact native inventory query changed row count", result.Err, len(result.Rows))
							}
							if shape.rows != 0 && reader.devices != nil && len(trustedDeviceListWire(t, result.Rows[0][8])) != shape.devices {
								t.Fatal("measured query changed safe-device lookahead")
							}
						}
						t.Logf("selected-devices=%t typed-bindings=%v first-observed=%s warm=%v", reader.devices != nil, oids, samples[0], samples[1:])
						// Reuse the native row-work oracle, allowing legitimate tiny
						// relation scans but rejecting unrelated/history amplification.
						measureTrustedDeviceRevokeSQL(t, f.ctx, attempt, reader.query, args, shape.rows, false)
					}
				})
			}
		})
	}
}
