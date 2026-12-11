//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSCIMStandaloneUnstartedRetirementStorage(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	keys := RequestKeyMigrationSource{Base: accounts, Version: 13}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 14}
	disposition := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 15, ValidationVersion: 16}
	provenance := SCIMStandalonePreparationProvenanceMigrationSource{Base: disposition, Version: 17, ValidationVersion: 18, IndexVersion: 19}
	history, err := (SCIMStandaloneUnstartedPreparationMigrationSource{Base: provenance, Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() <= 12 {
			continue
		}
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install preparation custody history", migration.Version(), err)
		}
	}
	namespace := "scim-" + strings.Repeat("d", 42) + "A-managed-patch-v1"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES($1,decode(repeat('01',32),'hex'))`, namespace); err != nil {
		t.Fatal(err)
	}
	key := func(n byte) []byte { return append(make([]byte, 15), n) }
	// These model only the database guard's row shapes. The native SCIM test
	// owns real provisioning, retirement, authority, hold and ciphertext proof.
	for _, original := range []struct {
		id      byte
		tenant  string
		profile bool
	}{{1, "tenant-a", true}, {2, "tenant-a", true}, {3, "tenant-a", false}, {4, "tenant-b", true}, {5, "tenant-a", true}, {6, "tenant-a", true}} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,
 key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext,
 scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,scim_preparation_profile,scim_preparation_policy_version)
 VALUES($1,$2,'scim-actor','service-account','PATCH','identity.scim.user-patch',decode(repeat('00',16),'hex')||$3,$3,
 decode(repeat('04',32),'hex'),1,decode('05','hex'),decode(repeat('06',32),'hex'),decode('0708','hex'),
 CASE WHEN $4 THEN 'AAAAAAAAAAAAAAAAAAAAAg' END,CASE WHEN $4 THEN 'provider' END,
 CASE WHEN $4 THEN 'AAAAAAAAAAAAAAAAAAAAAQ' END,CASE WHEN $4 THEN decode(repeat('09',32),'hex') END,CASE WHEN $4 THEN 1 END)`,
			namespace, original.tenant, key(original.id), original.profile); err != nil {
			t.Fatal("seed synthetic preparation custody", err)
		}
	}
	for _, id := range []byte{10, 11} {
		if _, err := pool.Raw().Exec(ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a',$2,decode(repeat('0a',32),'hex'),1,decode('0b','hex')) RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at)
 SELECT command_id,tenant_id,purpose,'pending',1,1,command_id,now()+interval '30 seconds',now(),now(),now() FROM claimed`,
			key(id), scimStandalonePreparationDispositionOperationID); err != nil {
			t.Fatal("seed pending disposal journal shape", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, key(2)); err != nil {
		t.Fatal("seed unrelated permanent retirement", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a','identity.scim.user-patch',decode(repeat('0c',32),'hex'),1,decode('0d','hex'))`, key(5)); err != nil {
		t.Fatal("seed winning original claim", err)
	}
	const erase = `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2 WHERE command_id=$1`
	const retire = retireSCIMStandaloneUnstartedPreparationSQL
	probeSCIMStandaloneUnstartedRetirementPlan(t, ctx, pool, namespace, key(1), key(10))
	requireGuard := func(err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatal("expected storage guard to deny", err)
		}
	}
	_, err = pool.Raw().Exec(ctx, erase, key(2), key(10))
	requireGuard(err)
	// An orphan retirement would hide a still-retained preparation from both
	// normal execution and future cleanup. It cannot commit independently.
	_, err = pool.Raw().Exec(ctx, retire, key(1), key(10))
	requireGuard(err)
	for _, commit := range []bool{false, true} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Exec(ctx, retire, key(1), key(10))
		if err != nil || tag.RowsAffected() != 1 {
			_ = tx.Rollback(ctx)
			t.Fatal("exact unstarted preparation should acquire a permanent fence", err)
		}
		tag, err = tx.Exec(ctx, erase, key(1), key(10))
		if err != nil || tag.RowsAffected() != 1 {
			_ = tx.Rollback(ctx)
			t.Fatal("exact typed retirement should permit its one erasure", err)
		}
		if commit {
			err = tx.Commit(ctx)
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
		var fenced, erased, journal bool
		if err := pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1 AND retired AND scim_preparation_retired_by=$2),
 EXISTS(SELECT 1 FROM identity.request_key_mappings WHERE command_id=$1 AND request_preparation_ciphertext IS NULL AND request_preparation_erased_by=$2),
 EXISTS(SELECT 1 FROM identity.commands WHERE command_id=$1)`, key(1), key(10)).Scan(&fenced, &erased, &journal); err != nil || fenced != commit || erased != commit || journal {
			t.Fatal("claim and erasure must commit together without inventing original journal history", err)
		}
	}
	for _, original := range []byte{3, 4} {
		_, err := pool.Raw().Exec(ctx, retire, key(original), key(10))
		requireGuard(err)
	}
	if tag, err := pool.Raw().Exec(ctx, retire, key(5), key(10)); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("retirement must not overwrite an existing original claim", err)
	}
	// An original reservation that has acquired, but not committed, the key
	// must also win arbitration. Use the real primary constraint, not a sleep
	// or guessed lock order; the competing statement has a bounded wait.
	originalTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer originalTx.Rollback(ctx)
	if _, err := originalTx.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a','identity.scim.user-patch',decode(repeat('0c',32),'hex'),1,decode('0d','hex'))`, key(6)); err != nil {
		t.Fatal(err)
	}
	cleanupTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupTx.Rollback(ctx)
	if _, err := cleanupTx.Exec(ctx, `SET LOCAL lock_timeout='50ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = cleanupTx.Exec(ctx, retire, key(6), key(10))
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "55P03" {
		t.Fatal("competing retirement did not join the original command's real lock", err)
	}
	if err := cleanupTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := originalTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if tag, err := pool.Raw().Exec(ctx, retire, key(6), key(10)); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("retirement replaced the committed winning claim", err)
	}
	_, err = pool.Raw().Exec(ctx, `UPDATE identity.identity_command_id_claims SET scim_preparation_retired_by=$2 WHERE command_id=$1`, key(1), key(11))
	requireGuard(err)
	_, err = pool.Raw().Exec(ctx, `DELETE FROM identity.identity_command_id_claims WHERE command_id=$1`, key(1))
	requireGuard(err)
	_, err = pool.Raw().Exec(ctx, erase, key(1), key(11))
	requireGuard(err)
}

func probeSCIMStandaloneUnstartedRetirementPlan(t *testing.T, ctx context.Context, pool *database.Pool, namespace string, original, disposition []byte) {
	t.Helper()
	// Warm, disposable cardinality/skew fixture. Command IDs and bindings are
	// synthetic; this measures the change's increment, not a customer's workload.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,
 key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT $1,CASE WHEN n<2800 THEN 'tenant-a' ELSE 'tenant-sparse' END,'background-scim','service-account','PATCH',
 'identity.scim.user-patch',decode(lpad(to_hex(n),64,'0'),'hex'),decode(lpad(to_hex(n),32,'0'),'hex'),
 decode(repeat('03',32),'hex'),1,decode('01','hex'),decode(repeat('04',32),'hex'),decode('0506','hex')
 FROM generate_series(1000,3047) AS n`, namespace); err != nil {
		t.Fatal("populate neighboring preparation custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claimed AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(n),32,'0'),'hex'),CASE WHEN n<5900 THEN 'tenant-a' ELSE 'tenant-sparse' END,$1,
 decode(repeat('08',32),'hex'),1,decode('09','hex') FROM generate_series(4000,6047) AS n RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claimed`,
		scimStandalonePreparationDispositionOperationID); err != nil {
		t.Fatal("populate neighboring retained command custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.request_key_mappings;
 ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands`); err != nil {
		t.Fatal(err)
	}
	for sample := range 3 {
		func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			for _, step := range []struct {
				name, sql, expected string
				args                []any
			}{
				{"retire", retireSCIMStandaloneUnstartedPreparationSQL, "Tuples Inserted: 1", []any{original, disposition}},
				{"erase", eraseSCIMStandalonePatchMappingSQL, "Index Scan using request_key_mappings_command_id_key", []any{original, disposition, "tenant-a"}},
			} {
				started := time.Now()
				rows, err := tx.Query(ctx, `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) `+step.sql, step.args...)
				if err != nil {
					t.Fatal(err)
				}
				var plan strings.Builder
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					plan.WriteString(line + "\n")
				}
				rows.Close()
				observed := plan.String()
				if rows.Err() != nil || !strings.Contains(observed, step.expected) || !strings.Contains(observed, "Execution Time:") {
					t.Fatalf("%s did not exercise the exact point write:\n%s", step.name, observed)
				}
				t.Logf("%s typed plan in rollback sample %d, client %s:\n%s", step.name, sample+1, time.Since(started), observed)
			}
			started := time.Now()
			if _, err := tx.Exec(ctx, `SET CONSTRAINTS identity.scim_preparation_retirement_requires_erasure IMMEDIATE`); err != nil {
				t.Fatal("deferred exact custody check", err)
			}
			t.Logf("deferred custody check sample %d client %s", sample+1, time.Since(started))
		}()
	}
}
