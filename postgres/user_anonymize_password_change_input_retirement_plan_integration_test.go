//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Reuse the native custody fixture and existing exact-retirement plan decoder.
// These are warm isolated incremental-cost witnesses, not production throughput,
// Password cryptography, cold-cache, durability or concurrent-lock measurements.
func TestUserAnonymizePasswordChangeUnclaimedInputRetirementQueriesAtScale(t *testing.T) {
	for _, distribution := range []struct {
		name       string
		percentage int32
	}{{"dense", 99}, {"sparse", 1}} {
		t.Run(distribution.name, func(t *testing.T) {
			f := unclaimedPasswordChangeRetirementNativeDatabase(t)
			populateHistoricalPhoneRetirementQueryNeighbors(t, historicalPhoneRetirementNativeFixture{pool: f.pool, scope: f.scope}, distribution.percentage)
			populatePasswordChangeRetirementQueryInputs(t, f, distribution.percentage)
			measurement, stop := context.WithTimeout(t.Context(), 60*time.Second)
			defer stop()
			f.ctx = measurement
			var engine, columns, indexes string
			var mappings, claims, commands, cascades, consumers int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('request_key_mappings','request_key_namespaces',
 'identity_command_id_claims','commands','users','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN
 ('request_key_mappings','request_key_namespaces','identity_command_id_claims','commands','users','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers)`).Scan(&engine, &columns, &indexes, &mappings, &claims, &commands, &cascades, &consumers); err != nil || mappings != 10002 || claims != 6002 || commands != 6002 || cascades != 6001 || consumers != 6001*28 {
				t.Fatal("unexpected populated exact-password-retirement corpus", mappings, claims, commands, cascades, consumers, err)
			}
			t.Logf("engine=%s columns=%s indexes=%s mappings=%d claims=%d commands=%d cascades=%d consumers=%d neighboring_tenant_share=%d percent; 4000 additional unclaimed same-route keyed inputs, one exact native target and one committed original comparator", engine, columns, indexes, mappings, claims, commands, cascades, consumers, distribution.percentage)
			t.Log("New query incremental cost, no predecessor. Actual string/string/string/string/string/uint32/[]byte admission bindings, []byte claim bindings, []byte/string/string/bool mapping bindings and five string storage-readiness bindings; binary codecs and inferred OIDs checked by existing retirement probe. Custom/generic plans, one discarded warmup and three warm rollback-isolated EXPLAIN ANALYZE samples. Actual public stage and deferred closure measured separately; setup, pool acquisition, cold cache, commit/durability and competing load excluded. Synthetic scale/distribution is not a production workload assertion.")
			guardSQL := strings.NewReplacer("=original", "=$1", "=marker", "=$2").Replace(passwordChangeRetirementAdmittedSQL)
			committedKey, err := base64.RawURLEncoding.Strict().DecodeString(string(f.committed))
			if err != nil {
				t.Fatal(err)
			}
			missing := make([]byte, 16)
			missing[0] = 0xf0
			foreignMarker := make([]byte, 16)
			foreignMarker[0] = 0x71
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				for sample := range 4 {
					func() {
						tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
						defer func() { _ = rollbackPreparation(tx) }()
						probe := func(name, sql string, args []any, rows float64) {
							t.Helper()
							plan, raw, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, sql, args)
							if plan.Rows != rows || plan.Loops != 1 {
								t.Fatalf("%s selected unexpected rows: %s", name, raw)
							}
							// The fixed catalog readiness probe has no application
							// relation access; its full plan and cost remain visible.
							// The existing exact-data-key bound applies to the data SQL.
							if sql != passwordChangeRetirementStorageSQL {
								assertHistoricalPhoneRetirementPointAccess(t, plan)
							}
							if sample != 0 {
								t.Logf("mode=%s sample=%d name=%s SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s plan=%s", mode, sample, name, sql, types, oids, elapsed, raw)
							}
						}
						admissionArgs := []any{string(f.scope.TenantID), string(f.scope.CascadeID), strconv.FormatUint(f.scope.Generation, 10), string(f.scope.UserID), strconv.FormatUint(f.selection.RetentionPolicyVersion, 10), f.selection.Contract.Version, f.selection.Contract.Fingerprint[:]}
						probe("admission-key-hit", passwordChangeRetirementAdmissionKeySQL, admissionArgs, 1)
						foreign := append([]any(nil), admissionArgs...)
						foreign[3] = "absent-password-subject"
						probe("admission-key-miss", passwordChangeRetirementAdmissionKeySQL, foreign, 0)
						probe("claim-insert", insertPasswordChangeRetirementClaimSQL, []any{f.key, f.marker}, 0)
						probe("claim-identical-conflict", insertPasswordChangeRetirementClaimSQL, []any{f.key, f.marker}, 0)
						probe("claim-existing-execution-conflict", insertPasswordChangeRetirementClaimSQL, []any{committedKey, f.marker}, 0)
						probe("claim-lock-hit", lockPasswordChangeRetirementClaimSQL, []any{f.key}, 1)
						probe("claim-lock-miss", lockPasswordChangeRetirementClaimSQL, []any{missing}, 0)
						admitted, err := LockUserAnonymizeConsumerAdmission(f.ctx, tx, f.scope, f.selection)
						if err != nil || admitted.Held {
							t.Fatal("retain complete native admission before guarded update", err)
						}
						probe("exact-storage-readiness", passwordChangeRetirementStorageSQL, passwordChangeRetirementReadinessBodies(), 1)
						var ready bool
						if err := tx.QueryRow(f.ctx, passwordChangeRetirementStorageSQL, passwordChangeRetirementReadinessBodies()...).Scan(&ready); err != nil || !ready {
							t.Fatal("native storage readiness did not retain the exact installed guard owners", err)
						}
						probe("mapping-hit", lockPasswordChangeRetirementMappingSQL, []any{f.key, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 1)
						probe("mapping-miss", lockPasswordChangeRetirementMappingSQL, []any{missing, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 0)
						probe("mapping-foreign-tenant", lockPasswordChangeRetirementMappingSQL, []any{f.key, "absent-password-tenant", f.coordinator.requestKeys.Namespace, true}, 0)
						probe("mapping-committed-conflict", lockPasswordChangeRetirementMappingSQL, []any{committedKey, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 0)
						for _, guard := range []struct {
							name        string
							key, marker []byte
							allowed     bool
						}{{"admission-guard-hit", f.key, f.marker, true}, {"admission-guard-no-original", missing, f.marker, false}, {"admission-guard-foreign-marker", f.key, foreignMarker, false}} {
							probe(guard.name, guardSQL, []any{guard.key, guard.marker}, 1)
							var allowed bool
							if err := tx.QueryRow(f.ctx, `SELECT identity.password_change_unclaimed_preparation_admitted($1,$2)`, guard.key, guard.marker).Scan(&allowed); err != nil || allowed != guard.allowed {
								t.Fatal("actual native admission guard returned wrong disposition", guard.name, err)
							}
						}
						probe("erase-miss", erasePasswordChangeRetirementInputSQL, []any{missing, f.marker, string(f.scope.TenantID)}, 0)
						probe("erase-hit-with-native-trigger", erasePasswordChangeRetirementInputSQL, []any{f.key, f.marker, string(f.scope.TenantID)}, 0)
						closure := closePasswordChangeRetirementQuerySample(t, f, tx)
						f.assertStaged(t, tx)
						probe("mapping-retired-retry-no-input", lockPasswordChangeRetirementMappingSQL, []any{f.key, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, false}, 1)
						probe("admission-guard-after-erasure", guardSQL, []any{f.key, f.marker}, 1)
						if sample != 0 {
							t.Logf("mode=%s sample=%d actual_deferred_guard_client=%s; native INSERT/UPDATE trigger times appear in EXPLAIN; outer transaction rolled back", mode, sample, closure)
						}
					}()
					for _, variant := range []struct {
						name     string
						original identity.CommandID
						staged   bool
					}{
						{"exact-hit", f.original, true},
						{"committed-conflict", f.committed, false},
						{"no-match", identity.CommandID(base64.RawURLEncoding.EncodeToString(missing)), false},
					} {
						func() {
							tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
							defer func() { _ = rollbackPreparation(tx) }()
							started := time.Now()
							got, err := f.coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(f.ctx, tx, f.scope, f.selection, variant.original, f.owner)
							elapsed := time.Since(started)
							if !variant.staged {
								if got != 0 || !errors.As(err, new(identity.ConflictError)) {
									t.Fatal("public stage adopted absent or committed original", variant.name, got, err)
								}
							} else if err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged {
								t.Fatal("public stage did not retire exact native input", got, err)
							}
							closure := closePasswordChangeRetirementQuerySample(t, f, tx)
							if variant.staged {
								f.assertStaged(t, tx)
							}
							if sample != 0 {
								t.Logf("mode=%s sample=%d case=%s actual_public_stage_client=%s actual_deferred_closure_client=%s", mode, sample, variant.name, elapsed, closure)
							}
						}()
					}
				}
			}
			var originalClaimed, inputPresent, markerAbsent bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 EXISTS(SELECT 1 FROM identity.identity_command_id_claims k WHERE k.command_id=r.command_id),
 r.request_preparation_ciphertext IS NOT NULL,r.request_preparation_erased_by IS NULL
 FROM identity.request_key_mappings r WHERE r.command_id=$1`, f.key).Scan(&originalClaimed, &inputPresent, &markerAbsent); err != nil || originalClaimed || !inputPresent || !markerAbsent {
				t.Fatal("rollback-isolated measurements changed original custody", err)
			}
		})
	}
}

func beginPasswordChangeRetirementQuerySample(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture, mode string) pgx.Tx {
	t.Helper()
	tx := f.begin(t)
	if _, err := tx.Exec(f.ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	return tx
}

func closePasswordChangeRetirementQuerySample(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture, tx pgx.Tx) time.Duration {
	t.Helper()
	started := time.Now()
	if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS identity.password_change_preparation_retirement_requires_erasure IMMEDIATE`); err != nil {
		t.Fatal("actual deferred retirement guard rejected complete native disposition", err)
	}
	return time.Since(started)
}

func populatePasswordChangeRetirementQueryInputs(t *testing.T, f unclaimedPasswordChangeRetirementNativeFixture, percentage int32) {
	t.Helper()
	setup, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	tx, err := f.pool.Raw().Begin(setup)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := tx.Exec(setup, `SET LOCAL statement_timeout='30s'; SET LOCAL lock_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(setup, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext)
 SELECT $1,CASE WHEN mod(n,100)<$2 THEN $3 ELSE 'password-retirement-query-other' END,
 $4,'user','POST','identity.password.change',decode('60'||lpad(to_hex(n),62,'0'),'hex'),
 decode('60'||lpad(to_hex(n),30,'0'),'hex'),decode(repeat('03',32),'hex'),1,decode('a0','hex'),$5,decode(repeat('07',64),'hex')
 FROM generate_series(1,4000) n`, f.coordinator.requestKeys.Namespace, percentage, string(f.scope.TenantID), string(f.scope.UserID), passwordChangeInputPreparationIdentity[:]); err != nil {
		t.Fatal("populate neighboring same-route unclaimed mappings", err)
	}
	if _, err := tx.Exec(setup, `ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(setup); err != nil {
		t.Fatal(err)
	}
}
