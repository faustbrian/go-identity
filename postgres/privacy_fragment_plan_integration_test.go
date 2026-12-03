//go:build integration

package postgres

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyFragmentPopulatedAccessPath(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	for _, statement := range []string{userSchemaSQL, privacyExportJobSQL, privacyExportFragmentSQL} {
		if _, err := pool.Raw().Exec(ctx, statement); err != nil {
			t.Fatal("install real fragment schema", err)
		}
	}
	// The hot tenant owns three quarters of the jobs. Most contributors have
	// two rows; one reaches the complete 2,048-chunk plus metadata bound.
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=12000 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'user-'||n::text,'active',1 FROM generate_series(1,16000) n;
INSERT INTO identity.privacy_export_jobs(tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt)
 SELECT tenant_id,user_id,lpad(n::text,22,'A'),lpad(n::text,22,'B'),1,'queued',
 '2026-01-01 00:00:00+00',decode(repeat('00',32),'hex'),decode('01','hex')
 FROM identity.users CROSS JOIN LATERAL (SELECT substring(user_id FROM 6)::integer AS n) numbered;
INSERT INTO identity.privacy_export_fragments(tenant_id,user_id,export_id,contributor_id,ordinal,envelope)
 SELECT tenant_id,user_id,export_id,'owner-seed',ordinal,decode(repeat('62',256),'hex')
 FROM identity.privacy_export_jobs CROSS JOIN generate_series(0,1) ordinal;
INSERT INTO identity.privacy_export_fragments(tenant_id,user_id,export_id,contributor_id,ordinal,envelope)
 SELECT tenant_id,user_id,export_id,'owner-dense',ordinal,decode(repeat('64',256),'hex')
 FROM identity.privacy_export_jobs CROSS JOIN generate_series(0,2048) ordinal WHERE user_id='user-1';
INSERT INTO identity.privacy_export_fragments(tenant_id,user_id,export_id,contributor_id,ordinal,envelope)
 SELECT tenant_id,user_id,export_id,'owner-sparse',ordinal,decode(repeat('73',256),'hex')
 FROM identity.privacy_export_jobs CROSS JOIN generate_series(0,2) ordinal WHERE user_id='user-16000';
ANALYZE identity.users; ANALYZE identity.privacy_export_jobs; ANALYZE identity.privacy_export_fragments;`
	if _, err := pool.Raw().Exec(ctx, cohort); err != nil {
		t.Fatal("populate skewed fragment cohort", err)
	}
	var server, tenantType, ordinalType, envelopeType, index string
	var jobs, fragments, hotJobs int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT pg_typeof(tenant_id)::text FROM identity.privacy_export_fragments LIMIT 1),
 (SELECT pg_typeof(ordinal)::text FROM identity.privacy_export_fragments LIMIT 1),
 (SELECT pg_typeof(envelope)::text FROM identity.privacy_export_fragments LIMIT 1),
 (SELECT indexdef FROM pg_indexes WHERE schemaname='identity' AND indexname='privacy_export_fragments_pkey'),
 (SELECT count(*) FROM identity.privacy_export_jobs),
 (SELECT count(*) FROM identity.privacy_export_fragments),
 (SELECT count(*) FROM identity.privacy_export_jobs WHERE tenant_id='tenant-hot')`).Scan(&server, &tenantType, &ordinalType, &envelopeType, &index, &jobs, &fragments, &hotJobs); err != nil || jobs != 16000 || fragments != 34052 || hotJobs != 12000 || ordinalType != "integer" || envelopeType != "bytea" {
		t.Fatal("representative fragment fixture unavailable", err)
	}
	t.Logf("PostgreSQL %s; 16,000 jobs, 34,052 fragment rows, 12,000 hot-tenant jobs; column types=%s/%s/%s; %s", server, tenantType, ordinalType, envelopeType, index)
	t.Log("Synthetic 256-byte envelopes; isolated warm-cache statement measurements, not encryption, whole-request, cold-cache, concurrency or production latency proof. Deferred foreign-key checks at commit are covered by functional integration, not rolled-back INSERT plans.")
	collectPlan := func(t *testing.T, rows pgx.Rows) string {
		t.Helper()
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal("collect executed fragment plan", err)
		}
		return strings.Join(lines, "\n")
	}

	t.Run("insert native Work bindings", func(t *testing.T) {
		wire := make([]byte, 256)
		for i := range wire {
			wire[i] = byte(i)
		}
		args := []any{"tenant-hot", "user-1", "AAAAAAAAAAAAAAAAAAAAA1", "owner-candidate", int32(1), wire}
		parameters, err := workParameters(insertPrivacyFragmentEnvelopeSQL, args)
		if err != nil {
			t.Fatal(err)
		}
		codecs := pgtype.NewMap()
		values, oids, formats, err := encodeWorkParameters(codecs, parameters)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SQL=%s; bindings=text(%q),text(%q),text(%q),text(%q),int32(1),bytea(256 synthetic bytes); actual Work OIDs=%v; formats=%v", insertPrivacyFragmentEnvelopeSQL, args[0], args[1], args[2], args[3], oids, formats)
		conn, err := pool.Raw().Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		for sample := range 3 {
			// Each execution gets its own rolled-back transaction. EXPLAIN
			// ANALYZE really inserts, but does not measure deferred commit work.
			for _, explain := range []bool{false, true} {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
					t.Fatal(err)
				}
				native := tx.Conn().PgConn()
				if explain {
					rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+insertPrivacyFragmentEnvelopeSQL, values, oids, formats, nil))
					t.Logf("sample=%d; INSERT instrumented server execution and buffers:\n%s", sample+1, collectPlan(t, rows))
				} else {
					started := time.Now()
					tag, err := native.ExecParams(ctx, insertPrivacyFragmentEnvelopeSQL, values, oids, formats, nil).Close()
					elapsed := time.Since(started)
					if err != nil || tag.RowsAffected() != 1 {
						t.Fatal("native INSERT did not stage exactly one envelope", err)
					}
					t.Logf("sample=%d; one INSERT statement client elapsed=%s, affected rows=%d; excludes transaction setup, result verification and rollback", sample+1, elapsed, tag.RowsAffected())
				}
				rows, err := tx.Query(ctx, selectPrivacyFragmentEnvelopesSQL, args[:4]...)
				if err != nil {
					t.Fatal(err)
				}
				var ordinal int32
				var observed []byte
				if !rows.Next() || rows.Scan(&ordinal, &observed) != nil || ordinal != 1 || !bytes.Equal(observed, wire) || rows.Next() {
					rows.Close()
					t.Fatal("insert result did not retain the exact scoped ordinal and envelope")
				}
				queryErr := rows.Err()
				rows.Close()
				if err := tx.Rollback(ctx); err != nil || queryErr != nil {
					t.Fatal("fragment INSERT execution or rollback failed", err, queryErr)
				}
			}
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_fragments`).Scan(&fragments); err != nil || fragments != 34052 {
			t.Fatal("rolled-back INSERT changed the fragment cohort", fragments, err)
		}
	})

	for _, tc := range []struct {
		name, tenant, user, export, owner string
		count                             int
		payload                           byte
	}{
		{"dense maximum chunk cohort", "tenant-hot", "user-1", "AAAAAAAAAAAAAAAAAAAAA1", "owner-dense", 2049, 'd'},
		{"sparse cohort", "tenant-0", "user-16000", "AAAAAAAAAAAAAAAAA16000", "owner-sparse", 3, 's'},
		{"missing contributor", "tenant-hot", "user-1", "AAAAAAAAAAAAAAAAAAAAA1", "owner-missing", 0, 0},
		{"different tenant", "tenant-0", "user-1", "AAAAAAAAAAAAAAAAAAAAA1", "owner-dense", 0, 0},
		{"different subject", "tenant-hot", "user-2", "AAAAAAAAAAAAAAAAAAAAA1", "owner-dense", 0, 0},
		{"different export", "tenant-hot", "user-1", "AAAAAAAAAAAAAAAAAAAAA2", "owner-dense", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, tc.user, tc.export, tc.owner}
			expectedEnvelope := bytes.Repeat([]byte{tc.payload}, 256)
			t.Logf("SQL=%s; native string/text bindings=%q,%q,%q,%q", selectPrivacyFragmentEnvelopesSQL, tc.tenant, tc.user, tc.export, tc.owner)
			for sample := range 3 {
				started := time.Now()
				rows, err := pool.Raw().Query(ctx, selectPrivacyFragmentEnvelopesSQL, args...)
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				for rows.Next() {
					var ordinal int32
					var envelope []byte
					if err := rows.Scan(&ordinal, &envelope); err != nil || ordinal != int32(count) || !bytes.Equal(envelope, expectedEnvelope) {
						rows.Close()
						t.Fatal("SELECT returned a different scope, payload or ordinal order", err)
					}
					count++
				}
				queryErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				if queryErr != nil || count != tc.count {
					t.Fatal("SELECT returned a different scoped row count", count, queryErr)
				}
				t.Logf("sample=%d; one SELECT returned %d ordered rows; client elapsed=%s includes transfer and result validation", sample+1, count, elapsed)
				rows, err = pool.Raw().Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+selectPrivacyFragmentEnvelopesSQL, args...)
				if err != nil {
					t.Fatal(err)
				}
				plan := collectPlan(t, rows)
				if !strings.Contains(plan, "Index Scan using privacy_export_fragments_pkey") || strings.Contains(plan, "Seq Scan") || strings.Contains(plan, "Sort") {
					t.Fatal("ordered fragment read lost its scoped primary-key access", plan)
				}
				t.Logf("sample=%d; SELECT instrumented server execution, examined rows and buffers:\n%s", sample+1, plan)
			}
		})
	}
}
