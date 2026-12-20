//go:build integration

package postgres_test

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Planner rows are not credential proofs. The genuine deletion/Work journey is
// TestReferencePostgresAPIKeyUserDeletionCheckpoint in the Reference module.
func TestDeletionBatchQueryPlans(t *testing.T) {
	f := setupNativeConsumer(t)
	service, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	template := metadataIssue(t, f, service, f.caller, "deletion-planner-template")
	_, sparse := f.register()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.keys(tenant_id,configuration_id,key_id,user_id,pepper_version,lookup_digest,record)
 SELECT tenant_id,configuration_id,'plan-'||lpad(n::text,22,'0'),
 CASE WHEN n%1000=0 THEN $4 ELSE user_id::text END,pepper_version,
 decode(md5(n::text)||md5(n::text),'hex'),record
 FROM identity_api_keys.keys CROSS JOIN generate_series(1,20000) n
 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, f.config.Configuration.Spec().ID, string(template.ID), string(sparse)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity_api_keys.keys`); err != nil {
		t.Fatal(err)
	}
	var server string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version')`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; genuine native schema, 20001 rows, dense owner19981/sparse20; synthetic records are never verified; no concurrency/cold-cache/production-scale claim", server)
	// This is the exact deletion_work.go Work query. ExecParams uses the same
	// four Go strings/text-binary bindings and int64/int8-binary limit as Work.
	const query = `SELECT configuration_id,key_id,record FROM identity_api_keys.keys WHERE tenant_id=$1 AND user_id=$2 AND (configuration_id,key_id)>($3,$4) ORDER BY configuration_id,key_id LIMIT $5 FOR UPDATE`
	oids := []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.Int8OID}
	formats := []int16{1, 1, 1, 1, 1}
	t.Logf("SQL=%s; binding types=string,string,string,string,int64; OIDs=%v; binary formats=%v", query, oids, formats)
	for _, indexed := range []bool{false, true} {
		if indexed {
			installMetadataPages(t, f, false)
		}
		for _, variant := range []struct {
			name, user, configuration, after string
			limit                            int64
		}{
			{"dense-first-max", string(f.user), "", "", 9},
			{"sparse-first", string(sparse), "", "", 9},
			{"sparse-tail", string(sparse), f.config.Configuration.Spec().ID, "plan-0000000000000000019000", 9},
			{"one-record-page", string(sparse), "", "", 2},
			{"no-owner", "absent-owner", "", "", 9},
			{"after-last", string(sparse), "zzzz", "", 9},
		} {
			for sample := 0; sample < 3; sample++ {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				limit := make([]byte, 8)
				binary.BigEndian.PutUint64(limit, uint64(variant.limit))
				values := [][]byte{[]byte(baselineTenant), []byte(variant.user), []byte(variant.configuration), []byte(variant.after), limit}
				began := time.Now()
				rows := pgx.RowsFromResultReader(pgtype.NewMap(), tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN(ANALYZE,BUFFERS) "+query, values, oids, formats, nil))
				var plan strings.Builder
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						rows.Close()
						_ = tx.Rollback(f.ctx)
						t.Fatal(err)
					}
					plan.WriteString(line)
					plan.WriteByte('\n')
				}
				err = rows.Err()
				rows.Close()
				elapsed := time.Since(began)
				_ = tx.Rollback(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("existing-owner-index=%t case=%s sample=%d client=%s:\n%s", indexed, variant.name, sample, elapsed, plan.String())
			}
		}
	}
}
