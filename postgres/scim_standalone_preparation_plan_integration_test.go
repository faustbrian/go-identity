//go:build integration

package postgres

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestSCIMStandalonePreparationMappingPointQueriesAtScale(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	base := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: accounts, Version: 13}, Version: 14}
	history, err := (SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 15, ValidationVersion: 16}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() <= 12 {
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install current request mapping schema", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	namespace := "scim-" + strings.Repeat("a", 43) + "-managed-patch-v1"
	foreignNamespace := "scim-" + strings.Repeat("b", 43) + "-managed-patch-v1"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity)
VALUES($1,decode(repeat('01',32),'hex')),($2,decode(repeat('02',32),'hex'))`, namespace, foreignNamespace); err != nil {
		t.Fatal(err)
	}
	// Match the populated migration fixture's storage shape, not an admitted
	// SCIM command. Authentic erasure/commit remains the protected owner test.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(
namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
fingerprint,fingerprint_key_version,safe_fields,created_at,request_preparation_identity,request_preparation_ciphertext)
SELECT $1,'tenant-a','service','service-account','PATCH','identity.scim.user-patch',
decode(lpad(to_hex(n),64,'0'),'hex'),decode(lpad(to_hex(n),32,'0'),'hex'),
decode(repeat('03',32),'hex'),1,decode('01','hex'),'2026-01-02 03:04:05+00',
convert_to(repeat('p',32),'UTF8'),convert_to('retained-legacy-ciphertext','UTF8')
FROM generate_series(1,2000) n`, namespace); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.request_key_mappings; ANALYZE identity.request_key_namespaces`); err != nil {
		t.Fatal(err)
	}
	var version, commandType, namespaceType, indexes string
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
(SELECT pg_typeof(command_id)::text FROM identity.request_key_mappings LIMIT 1),
(SELECT pg_typeof(namespace)::text FROM identity.request_key_mappings LIMIT 1),
(SELECT count(*) FROM identity.request_key_mappings),
(SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename='request_key_mappings')`).Scan(&version, &commandType, &namespaceType, &count, &indexes); err != nil || commandType != "bytea" || count != 2000 {
		t.Fatal("mapping context unavailable", err)
	}
	t.Logf("PostgreSQL %s; 2,000 prepared mappings in one tenant/actor/namespace, two namespaces; columns=%s/%s; indexes=%s", version, commandType, namespaceType, indexes)
	commandID := func(n uint64) []byte {
		id := make([]byte, 16)
		binary.BigEndian.PutUint64(id[8:], n)
		return id
	}
	hit, absent, marker := commandID(1), commandID(2001), commandID(2002)
	for _, test := range []struct {
		name string
		sql  string
		args []any
		read bool
		hit  bool
	}{
		{"read exact", readSCIMStandalonePatchMappingSQL, []any{hit, namespace, "tenant-a", "service"}, true, true},
		{"read absent", readSCIMStandalonePatchMappingSQL, []any{absent, namespace, "tenant-a", "service"}, true, false},
		{"read foreign namespace", readSCIMStandalonePatchMappingSQL, []any{hit, foreignNamespace, "tenant-a", "service"}, true, false},
		{"erase absent", eraseSCIMStandalonePatchMappingSQL, []any{absent, marker, "tenant-a"}, false, false},
		{"erase foreign tenant", eraseSCIMStandalonePatchMappingSQL, []any{hit, marker, "tenant-b"}, false, false},
		{"erase potential exact", eraseSCIMStandalonePatchMappingSQL, []any{hit, marker, "tenant-a"}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			statementName := "mapping_point_" + strings.ReplaceAll(test.name, " ", "_")
			description, err := tx.Prepare(ctx, statementName, test.sql)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SQL=%s; driver binding types=%T/%T/%T; parameter OIDs=%v", test.sql, test.args[0], test.args[1], test.args[2], description.ParamOIDs)
			if test.read {
				t.Logf("fourth driver binding type=%T", test.args[3])
			}
			observe := func() {
				t.Helper()
				if !test.read {
					tag, err := tx.Exec(ctx, statementName, test.args...)
					if err != nil || tag.RowsAffected() != 0 {
						t.Fatal("erase no-match changed storage", err)
					}
					return
				}
				var fingerprint, preparation, key, ciphertext []byte
				var fingerprintVersion int64
				err := tx.QueryRow(ctx, statementName, test.args...).Scan(&fingerprint, &fingerprintVersion, &preparation, &key, &ciphertext)
				if !test.hit {
					if !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("mapping escaped exact read scope", err)
					}
					return
				}
				if err != nil || fingerprintVersion != 1 || !bytes.Equal(fingerprint, bytes.Repeat([]byte{3}, 32)) || !bytes.Equal(preparation, bytes.Repeat([]byte{'p'}, 32)) || !bytes.Equal(key, bytes.Repeat([]byte{1}, 32)) || string(ciphertext) != "retained-legacy-ciphertext" {
					t.Fatal("exact mapping read changed its retained result", err)
				}
			}
			// EXPLAIN without ANALYZE is deliberate for a possible erase hit:
			// this storage-only fixture must not manufacture pending authority.
			potentialErase := !test.read && test.hit
			options := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
			if potentialErase {
				options = "EXPLAIN (FORMAT JSON) "
			} else {
				observe()
			}
			for sample := range 3 {
				var wire []byte
				if err := tx.QueryRow(ctx, options+test.sql, test.args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []scimStandaloneMappingPlan
				if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid mapping plan", err)
				}
				var mapping *scimStandaloneMappingPlanNode
				var visit func(*scimStandaloneMappingPlanNode)
				visit = func(node *scimStandaloneMappingPlanNode) {
					if node.Relation == "request_key_mappings" && node.NodeType != "ModifyTable" {
						mapping = node
					}
					for i := range node.Plans {
						visit(&node.Plans[i])
					}
				}
				visit(&plans[0].Plan)
				if mapping == nil || mapping.NodeType != "Index Scan" || mapping.PlanRows > 1 {
					t.Fatal("mapping lookup did not use a bounded index scan")
				}
				byCommand := mapping.IndexName == "request_key_mappings_command_id_key" && strings.Contains(mapping.IndexCond, "command_id =")
				// A registered namespace with no mappings can be cheaper to
				// reject by its empty key range than by the original command.
				emptyForeignRange := test.name == "read foreign namespace" && mapping.IndexName == "request_key_mappings_pkey" &&
					strings.Contains(mapping.IndexCond, "namespace") && mapping.ActualRows == 0 && mapping.Removed == 0 && mapping.SharedHits+mapping.SharedReads <= 4
				if !byCommand && !emptyForeignRange {
					t.Fatal("mapping lookup did not use the unique command or an empty namespace range")
				}
				if potentialErase {
					t.Logf("sample=%d; potential exact erase estimated mapping rows=%g; not executed, no admitted erasure/write/commit timing claim", sample+1, mapping.PlanRows)
					continue
				}
				wantRows := 0.0
				if test.hit {
					wantRows = 1
				}
				if mapping.ActualRows != wantRows || mapping.ActualLoops > 1 || mapping.ActualRows+mapping.Removed > 1 {
					t.Fatalf("mapping observation exceeded one candidate: %s", wire)
				}
				began := time.Now()
				for range 8 {
					observe()
				}
				t.Logf("sample=%d; 8 warm isolated calls client total=%s; server instrumented execution=%gms, mapping rows=%g loops=%g removed=%g shared blocks=%g", sample+1, time.Since(began), plans[0].ExecutionTime, mapping.ActualRows, mapping.ActualLoops, mapping.Removed, plans[0].Plan.SharedHits+plans[0].Plan.SharedReads)
			}
		})
	}
	var retained, erased int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER (WHERE request_preparation_ciphertext IS NOT NULL),
count(*) FILTER (WHERE request_preparation_erased_by IS NOT NULL) FROM identity.request_key_mappings`).Scan(&retained, &erased); err != nil || retained != 2000 || erased != 0 {
		t.Fatal("point-access evidence changed preparation custody", err)
	}
	t.Log("New statements have no predecessor comparison; warm pinned-transaction client samples exclude setup/connection acquisition. No production scale, cold cache, contention, full owner-operation latency or erasure/commit claim.")
}

type scimStandaloneMappingPlan struct {
	Plan          scimStandaloneMappingPlanNode `json:"Plan"`
	ExecutionTime float64                       `json:"Execution Time"`
}

type scimStandaloneMappingPlanNode struct {
	NodeType    string                          `json:"Node Type"`
	Relation    string                          `json:"Relation Name"`
	IndexName   string                          `json:"Index Name"`
	IndexCond   string                          `json:"Index Cond"`
	PlanRows    float64                         `json:"Plan Rows"`
	ActualRows  float64                         `json:"Actual Rows"`
	ActualLoops float64                         `json:"Actual Loops"`
	Removed     float64                         `json:"Rows Removed by Filter"`
	SharedHits  float64                         `json:"Shared Hit Blocks"`
	SharedReads float64                         `json:"Shared Read Blocks"`
	Plans       []scimStandaloneMappingPlanNode `json:"Plans"`
}
