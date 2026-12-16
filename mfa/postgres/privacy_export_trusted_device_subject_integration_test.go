//go:build integration

package mfapostgres

import (
	"context"
	"reflect"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// Diagnostic index-consumer prototype only. This is not a trusted-device
// exporter, tracked cut, credential reader, native issuance or privacy admission.
const privacyTrustedDeviceSubjectPrototypeSQL = `SELECT device_id,issued_at
 FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2
 ORDER BY device_id LIMIT $3::integer`

func TestPrivacyTrustedDeviceSubjectMigrationPopulatedPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	foreign := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "query-other-owner")
	otherTenant := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "query-other-owner")
	sparse := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "sparse-owner")
	foreignSame := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "storage-owner")
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "query-other-owner", foreign, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "query-other-owner", otherTenant, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "sparse-owner", sparse, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "sparse-owner", sparse, "deployment-b", "active", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "storage-owner", foreignSame, "deployment-a", "revoked", 1)
	historical := f.command(t, "tenant-a", "identity.mfa.trusted-device-revoke")
	seed, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	seedTrustedDeviceRevokeQueryLoad(t, f.ctx, seed, historical, time.Now().UTC().Truncate(time.Microsecond))
	if err := seed.Commit(f.ctx); err != nil {
		t.Fatal("commit owned native storage corpus before concurrent build", err)
	}
	state := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT md5(string_agg(to_jsonb(d)::text,'' ORDER BY tenant_id,user_id,device_id))
 ||':'||(SELECT count(*)::text FROM identity.commands)||':'||(SELECT count(*)::text FROM signup_factor_events)
 FROM identity_mfa.trusted_devices d`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := state()
	var priorIndexes string
	const retainedIndexes = `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity_mfa' AND tablename='trusted_devices' AND indexname<>'mfa_trusted_device_privacy_subject'`
	if err := f.pool.Raw().QueryRow(f.ctx, retainedIndexes).Scan(&priorIndexes); err != nil {
		t.Fatal(err)
	}
	var engine, columns string
	var total, retained, foreignCount int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='trusted_devices'),
 count(*),count(*) FILTER(WHERE tenant_id='tenant-a' AND user_id='storage-owner' AND state='revoked'),count(*) FILTER(WHERE tenant_id='tenant-b') FROM identity_mfa.trusted_devices`).Scan(&engine, &columns, &total, &retained, &foreignCount); err != nil || total != 7307 || retained != 1201 || foreignCount != 1502 {
		t.Fatal("native retained-history corpus differs from declared scale", err, total, retained, foreignCount)
	}
	t.Logf("engine=%s; device rows=%d; selected revoked=%d; foreign-tenant rows=%d; columns=%s; original indexes:\n%s", engine, total, retained, foreignCount, columns, priorIndexes)
	conn, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	targets := []struct {
		name, tenant, user string
		count              int
	}{
		{"dense-retained", "tenant-a", "storage-owner", 101},
		{"sparse-all-states", "tenant-a", "sparse-owner", 2},
		{"foreign-same-subject", "tenant-b", "storage-owner", 1},
		{"missing-subject", "tenant-a", "missing", 0},
		{"missing-tenant", "missing", "storage-owner", 0},
	}
	beforeRows := make(map[string][]privacyTrustedDeviceSubjectPrototypeRow)
	for _, target := range targets {
		beforeRows[target.name] = measurePrivacyTrustedDeviceSubjectPrototype(t, f.ctx, conn.Conn(), target.tenant, target.user, target.count, false)
	}
	// The native predecessor fixture installed its exact schema directly. The
	// normal Runner records and executes only this newly allocated suffix; it
	// must not reinstall or rewrite those existing native tables and histories.
	history, err := (PrivacyExportTrustedDeviceSubjectMigrationSource{Base: privacyTrustedDeviceSubjectBase(), Version: 15}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	step := history[len(history)-1]
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(trustedDeviceRevokeStorageHistory{step}, backend)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("native nontransactional concurrent index install", err)
	}
	buildElapsed := time.Since(started)
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("native recorded migration replay", err)
	}
	var valid, ready, nonpartial bool
	var definition string
	var bytes int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT i.indisvalid,i.indisready,i.indpred IS NULL,pg_get_indexdef(i.indexrelid),pg_relation_size(i.indexrelid)
 FROM pg_index i WHERE i.indexrelid='identity_mfa.mfa_trusted_device_privacy_subject'::regclass`).Scan(&valid, &ready, &nonpartial, &definition, &bytes); err != nil || !valid || !ready || !nonpartial || bytes <= 0 {
		t.Fatal("all-state subject index is not valid/ready/nonpartial", err, valid, ready, nonpartial, bytes)
	}
	var afterIndexes string
	if err := f.pool.Raw().QueryRow(f.ctx, retainedIndexes).Scan(&afterIndexes); err != nil || afterIndexes != priorIndexes || state() != before {
		t.Fatal("index install changed issued/retained rows, command/event counts or original partial indexes", err)
	}
	t.Logf("installed=%s; ready=%t valid=%t nonpartial=%t bytes=%d elapsed=%s; no device/command/event rewrites; revert can retain additive index", definition, ready, valid, nonpartial, bytes, buildElapsed)
	for _, target := range targets {
		t.Run(target.name, func(t *testing.T) {
			after := measurePrivacyTrustedDeviceSubjectPrototype(t, f.ctx, conn.Conn(), target.tenant, target.user, target.count, true)
			if !reflect.DeepEqual(after, beforeRows[target.name]) {
				t.Fatal("subject index changed exact retained row IDs, persisted issued_at, scope or order")
			}
		})
	}
}

type privacyTrustedDeviceSubjectPrototypeRow struct {
	id     string
	issued time.Time
}

func measurePrivacyTrustedDeviceSubjectPrototype(t *testing.T, ctx context.Context, conn *pgx.Conn, tenant, user string, expected int, after bool) []privacyTrustedDeviceSubjectPrototypeRow {
	t.Helper()
	values, oids, formats := privacyTOTPPlanBindings(t, tenant, user, int32(101))
	t.Logf("after=%t exact diagnostic SQL=%s; string,string,int32 native binary OIDs=%v formats=%v; tenant=%s subject=%s", after, privacyTrustedDeviceSubjectPrototypeSQL, oids, formats, tenant, user)
	var selected []privacyTrustedDeviceSubjectPrototypeRow
	for sample := 0; sample < 4; sample++ {
		started := time.Now()
		rows := pgx.RowsFromResultReader(pgtype.NewMap(), conn.PgConn().ExecParams(ctx, privacyTrustedDeviceSubjectPrototypeSQL, values, oids, formats, nil))
		var current []privacyTrustedDeviceSubjectPrototypeRow
		for rows.Next() {
			var row privacyTrustedDeviceSubjectPrototypeRow
			if err := rows.Scan(&row.id, &row.issued); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if row.issued.IsZero() || len(current) > 0 && row.id <= current[len(current)-1].id {
				rows.Close()
				t.Fatal("native retained rows lost exact timestamp or deterministic order")
			}
			current = append(current, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
		if len(current) != expected {
			t.Fatal("all-state subject query lost retained/foreign/empty boundary", len(current), expected)
		}
		if sample > 0 {
			t.Logf("after=%t returned=%d warm-client=%s", after, len(current), time.Since(started))
		}
		selected = current
	}
	if after {
		privacyTOTPPlanEvidence(t, ctx, conn.PgConn(), privacyTrustedDeviceSubjectPrototypeSQL, values, oids, formats, expected, 101, 101)
	} else {
		rows := pgx.RowsFromResultReader(pgtype.NewMap(), conn.PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+privacyTrustedDeviceSubjectPrototypeSQL, values, oids, formats, nil))
		wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("same-source pre-index normal-plan baseline: %s", wire)
	}
	return selected
}
