//go:build integration

package postgres

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePasswordChangeOutputAttributionNativePartitionPlans(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	installUnlinkPreparationHistory(t, f.ctx, f.pool, UserAnonymizePasswordChangeOutputAttributionMigrationSource{
		Base: passwordChangeOutputAttributionHistory(t), Version: 26, IndexVersion: 27,
	})
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'attribution-neighbor','neighbor-'||n::text,'active',1 FROM generate_series(1,4000) n`); err != nil {
		t.Fatal("populate neighboring native user cardinality", err)
	}
	var selectedKey []byte
	for i := range 2048 {
		subject := "active-user"
		if i >= 1024 {
			subject = "writer-first"
		}
		request, reservation, owner := f.reserve(t, subject)
		if i != 0 && i != 1 && i != 1024 {
			continue
		}
		tx := f.begin(t)
		f.lockWriter(t, tx, request, subject)
		if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-native-plan-output")); err != nil {
			t.Fatal("retain legitimate indexed native output", err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			selectedKey, _ = base64.RawURLEncoding.DecodeString(string(request.commandID))
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity.commands;
ANALYZE identity.request_key_mappings; ANALYZE identity.identity_command_id_claims; ANALYZE identity.users;`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, retained, attributed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),count(*),count(*) FILTER(WHERE preparation_ciphertext IS NOT NULL),
 count(*) FILTER(WHERE preparation_ciphertext IS NOT NULL AND password_change_output_subject_id IS NOT NULL)
 FROM identity.commands`).Scan(&engine, &total, &retained, &attributed); err != nil || total != 2048 || retained != 3 || attributed != retained {
		t.Fatal("native attribution corpus changed", total, retained, attributed, err)
	}
	t.Logf("engine=%s original_commands=%d retained_native_pending_outputs=%d attributed=%d selected_subject_history=1024 sibling_history=1024 users=4004", engine, total, retained, attributed)
	t.Log("No predecessor for the new lookup/index. Real native reservation and retainJournalPreparation paths run with both installed guards; no trigger is bypassed. Native []byte/string bindings, normal planner, one discarded warmup and three warm serial samples. Measurements exclude setup, pool acquisition, cold cache, concurrent load, cryptographic Password admission, commit durability, whole-account cleanup and production throughput. Each retained output performs this added exact lookup plus the unchanged retention lookup.")
	lookup := strings.NewReplacer("NEW.command_id", "$1", "NEW.tenant_id", "$2").Replace(passwordChangeOutputAttributionSubjectSQL)
	for _, variant := range []struct {
		name, tenant string
		key          []byte
		want         int
	}{
		{"native-active", "output-retention", selectedKey, 1},
		{"foreign-tenant", "attribution-neighbor", selectedKey, 0},
		{"absent-original", "output-retention", make([]byte, 16), 0},
	} {
		t.Run(variant.name, func(t *testing.T) {
			for sample := range 4 {
				tx := f.begin(t)
				codecs := pgtype.NewMap()
				values, oids, formats, err := encodeWorkParameters(codecs, []any{variant.key, variant.tenant})
				if err != nil || len(oids) != 2 || oids[0] != pgtype.ByteaOID || oids[1] != pgtype.TextOID {
					t.Fatal("native attribution lookup binding types changed", oids, err)
				}
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+lookup, values, oids, formats, nil))
				wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				var plans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode native attribution lookup plan", err)
				}
				assertPasswordChangeOutputRetentionPlan(t, plans[0].Plan)
				started := time.Now()
				rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, lookup, values, oids, formats, nil))
				selected, err := pgx.CollectRows(rows, pgx.RowTo[string])
				elapsed := time.Since(started)
				if err != nil || len(selected) != variant.want || variant.want == 1 && selected[0] != "active-user" {
					t.Fatal("native attribution lookup changed exact mapped subject", len(selected), err)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				if sample != 0 {
					t.Logf("lookup=%s sample=%d SQL=%s Go_bindings=[]byte,string OIDs=%v matched=%d server_ms=%g client_read=%s plan=%s", variant.name, sample, lookup, oids, variant.want, plans[0].ExecutionTime, elapsed, wire)
				}
			}
		})
	}
	const partition = `SELECT command_id FROM identity.commands
 WHERE tenant_id=$1 AND password_change_output_subject_id=$2 AND purpose='identity.password.change'
 AND preparation_ciphertext IS NOT NULL ORDER BY command_id LIMIT 1`
	for _, variant := range []struct {
		tenant, subject string
		want            int
	}{
		{"output-retention", "active-user", 1},
		{"output-retention", "writer-first", 1},
		{"output-retention", "held-user", 0},
		{"attribution-neighbor", "active-user", 0},
	} {
		for sample := range 4 {
			tx := f.begin(t)
			var wire []byte
			if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+partition, variant.tenant, variant.subject).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var plans []scimStandaloneMappingPlan
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode native live-output partition plan")
			}
			assertPasswordChangeOutputAttributionPartitionPlan(t, plans[0].Plan)
			started := time.Now()
			rows, err := tx.Query(f.ctx, partition, variant.tenant, variant.subject)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
			elapsed := time.Since(started)
			if err != nil || len(selected) != variant.want {
				t.Fatal("live-output partition returned a sibling or omitted original custody", len(selected), err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			if sample != 0 {
				t.Logf("partition_subject=%s sample=%d SQL=%s Go_bindings=string,string matched=%d server_ms=%g client_read=%s plan=%s", variant.subject, sample, partition, variant.want, plans[0].ExecutionTime, elapsed, wire)
			}
		}
	}
}

func assertPasswordChangeOutputAttributionPartitionPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	seen := false
	var visit func(scimStandaloneMappingPlanNode)
	visit = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" {
			seen = true
			if node.Relation != "commands" || node.IndexName != "commands_password_change_live_output_subject" ||
				(node.NodeType != "Index Scan" && node.NodeType != "Index Only Scan") ||
				!strings.Contains(node.IndexCond, "tenant_id") || !strings.Contains(node.IndexCond, "password_change_output_subject_id") ||
				node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("live-output read escaped its indexed subject range: node=%s relation=%s index=%s condition=%s rows=%g removed=%g loops=%g", node.NodeType, node.Relation, node.IndexName, node.IndexCond, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !seen || root.SharedHits+root.SharedReads > 32 {
		t.Error("live-output partition lacked bounded indexed access")
	}
}
