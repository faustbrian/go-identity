//go:build integration

package postgres

import (
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSCIMStandalonePreparationPopulatedMigrationGuards(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	base := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: accounts, Version: 13}, Version: 14}
	apply := func(source migrations.Source, after migrations.Version) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load forward history", err)
		}
		for _, migration := range history {
			if migration.Version() <= after {
				continue
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("begin migration", err)
			}
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("forward migration", migration.Version(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit migration", migration.Version(), err)
			}
		}
	}
	apply(base, 12)

	namespace := "scim-" + strings.Repeat("a", 43) + "-managed-patch-v1"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES($1,decode(repeat('01',32),'hex'))`, namespace); err != nil {
		t.Fatal("namespace fixture", err)
	}
	// These are mapping-storage fixtures only. No command state or execution
	// authority is manufactured to make an erase appear authentic.
	insert := func(id int, prepared bool) error {
		var preparationIdentity, ciphertext any
		if prepared {
			preparationIdentity = []byte(strings.Repeat("p", 32))
			ciphertext = []byte("retained-legacy-ciphertext")
		}
		_, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(
namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
fingerprint,fingerprint_key_version,safe_fields,created_at,request_preparation_identity,request_preparation_ciphertext)
VALUES($1,'tenant-a','service','service-account','PATCH','identity.scim.user-patch',
decode(lpad(to_hex($2::int),64,'0'),'hex'),decode(lpad(to_hex($2::int),32,'0'),'hex'),
decode(repeat('03',32),'hex'),1,decode('01','hex'),'2026-01-02 03:04:05+00',$3,$4)`, namespace, id, preparationIdentity, ciphertext)
		return err
	}
	for id, prepared := range map[int]bool{1: true, 2: false} {
		if err := insert(id, prepared); err != nil {
			t.Fatal("legacy mapping fixture", err)
		}
	}
	legacySnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(m)-'request_preparation_erased_by' ORDER BY command_id)::text
FROM identity.request_key_mappings m WHERE command_id IN (decode(lpad('1',32,'0'),'hex'),decode(lpad('2',32,'0'),'hex'))`).Scan(&snapshot); err != nil {
			t.Fatal("legacy mapping snapshot", err)
		}
		return snapshot
	}
	before := legacySnapshot()
	source := SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 15, ValidationVersion: 16}
	apply(source, 14)
	if after := legacySnapshot(); after != before {
		t.Fatal("forward installation changed populated legacy mappings")
	}
	var validated bool
	if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_constraint
WHERE conrelid='identity.request_key_mappings'::regclass AND conname='identity_request_preparation_disposition_shape'`).Scan(&validated); err != nil || !validated {
		t.Fatal("forward shape validation was not installed", err)
	}
	for id, prepared := range map[int]bool{3: true, 4: false} {
		if err := insert(id, prepared); err != nil {
			t.Fatal("ordinary mapping insert rejected after upgrade", err)
		}
	}

	for _, attempt := range []struct {
		name string
		sql  string
	}{
		{"unchanged update", `UPDATE identity.request_key_mappings SET safe_fields=safe_fields`},
		{"unprepared update", `UPDATE identity.request_key_mappings SET safe_fields=safe_fields WHERE request_preparation_identity IS NULL`},
		{"age rewrite", `UPDATE identity.request_key_mappings SET created_at=created_at-interval '1 day'`},
		{"command reassignment", `UPDATE identity.request_key_mappings SET command_id=decode(repeat('09',16),'hex')`},
		{"tenant reassignment", `UPDATE identity.request_key_mappings SET tenant_id='tenant-b'`},
		{"fingerprint rewrite", `UPDATE identity.request_key_mappings SET fingerprint=decode(repeat('09',32),'hex')`},
		{"preparation identity rewrite", `UPDATE identity.request_key_mappings SET request_preparation_identity=decode(repeat('09',32),'hex') WHERE request_preparation_ciphertext IS NOT NULL`},
		{"ciphertext reseal", `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=decode('ff','hex') WHERE request_preparation_ciphertext IS NOT NULL`},
		{"ciphertext clear without marker", `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL WHERE request_preparation_ciphertext IS NOT NULL`},
		{"erase without pending disposition", `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=decode(repeat('09',16),'hex') WHERE request_preparation_ciphertext IS NOT NULL`},
		{"fabricated marker insert", `INSERT INTO identity.request_key_mappings(
namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,
fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_erased_by)
SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,decode(repeat('09',32),'hex'),
decode(repeat('08',16),'hex'),fingerprint,fingerprint_key_version,safe_fields,
request_preparation_identity,decode(repeat('07',16),'hex') FROM identity.request_key_mappings
WHERE command_id=decode(lpad('1',32,'0'),'hex')`},
		{"delete", `DELETE FROM identity.request_key_mappings`},
		{"empty delete", `DELETE FROM identity.request_key_mappings WHERE false`},
		{"truncate", `TRUNCATE identity.request_key_mappings`},
	} {
		t.Run(attempt.name, func(t *testing.T) {
			_, err := pool.Raw().Exec(ctx, attempt.sql)
			var constraint *pgconn.PgError
			if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.Message != "immutable request correlation" {
				t.Fatal("direct mapping mutation did not fail at the immutability guard", err)
			}
		})
	}
	if after := legacySnapshot(); after != before {
		t.Fatal("denied mutations changed legacy mappings")
	}
	var prepared, unprepared, erased int
	if err := pool.Raw().QueryRow(ctx, `SELECT
count(*) FILTER (WHERE request_preparation_identity=convert_to(repeat('p',32),'UTF8') AND request_preparation_ciphertext=convert_to('retained-legacy-ciphertext','UTF8')),
count(*) FILTER (WHERE request_preparation_identity IS NULL AND request_preparation_ciphertext IS NULL),
count(*) FILTER (WHERE request_preparation_erased_by IS NOT NULL)
FROM identity.request_key_mappings`).Scan(&prepared, &unprepared, &erased); err != nil || prepared != 2 || unprepared != 2 || erased != 0 {
		t.Fatal("ordinary mapping custody or immutability changed", err)
	}
}
