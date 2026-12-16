//go:build integration

package postgres

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordChangeOutputLegacyAttributionNativeLookupPlans(t *testing.T) {
	f := passwordChangeOutputLegacyAttributionDatabase(t)
	// The two originals were retained before the attribution expansion. Add
	// only ordinary active native writers after it; do not manufacture legacy
	// subjects or another admission authority merely to enlarge the corpus.
	const background = 2048
	for range background {
		request, reservation, owner := f.native.reserve(t, "writer-first")
		tx := f.native.begin(t)
		f.native.lockWriter(t, tx, request, "writer-first")
		if err := retainJournalPreparation(f.native.ctx, tx, request, reservation, owner, []byte("synthetic-native-plan-output")); err != nil {
			t.Fatal("retain ordinary active native background output", err)
		}
		if err := tx.Commit(f.native.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.native.pool.Raw().Exec(f.native.ctx, `ANALYZE identity.commands;
ANALYZE identity.identity_command_id_claims; ANALYZE identity.request_key_mappings;
ANALYZE identity.users; ANALYZE identity.user_anonymize_cascades;
ANALYZE identity.user_anonymize_consumers;`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var commands, claims, mappings, unattributed int
	if err := f.native.pool.Raw().QueryRow(f.native.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN
 ('commands','identity_command_id_claims','request_key_mappings','users','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN
 ('commands','identity_command_id_claims','request_key_mappings','users','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.password.change'
 AND preparation_ciphertext IS NOT NULL AND password_change_output_subject_id IS NULL)`).Scan(
		&engine, &columns, &indexes, &commands, &claims, &mappings, &unattributed); err != nil ||
		commands != background+3 || claims != background+3 || mappings != background+2 || unattributed != 2 {
		t.Fatal("native background or original legacy corpus changed", commands, claims, mappings, unattributed, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d claims=%d mappings=%d legacy_outputs=%d", engine, columns, indexes, commands, claims, mappings, unattributed)
	t.Log("New exact-original operation; no predecessor. Background is skewed toward one ordinary active sibling; legacy originals include one pending admitted subject and one unrelated active sibling. One discarded warmup and three warm samples, native typed bindings, no forced planner or new index. These are bounded point-work measurements, not cold-cache, production-scale, throughput, cryptography or commit/durability evidence.")

	// Explain the installed guard's actual SELECT, replacing only its three
	// composite-record fields with the same typed driver-bound values.
	_, guard, ok := strings.Cut(passwordChangeOutputLegacyAttributionDispositionBodySQL, " PERFORM 1 FROM ")
	if !ok {
		t.Fatal("installed legacy guard SELECT unavailable")
	}
	guard, _, ok = strings.Cut(guard, ";\n IF NOT FOUND")
	if !ok {
		t.Fatal("installed legacy guard SELECT boundary unavailable")
	}
	guard = "SELECT 1 FROM " + strings.NewReplacer("prior_command.command_id", "$1", "prior_command.tenant_id", "$2",
		"next_command.password_change_output_subject_id", "$3").Replace(guard)
	missing := make([]byte, 16)
	missing[0], missing[15] = 127, 127
	for _, variant := range []struct {
		name, tenant, subject  string
		key                    []byte
		claimRows, journalRows int
		guardRows              int
	}{
		{"original", string(f.scope.TenantID), string(f.scope.UserID), f.key, 1, 1, 1},
		{"missing", string(f.scope.TenantID), string(f.scope.UserID), missing, 0, 0, 0},
		{"foreign-tenant", "unrelated-plan-tenant", string(f.scope.UserID), f.key, 1, 0, 0},
		{"unrelated-subject", string(f.scope.TenantID), "writer-first", f.key, 1, 1, 0},
	} {
		t.Run(variant.name, func(t *testing.T) {
			for _, query := range []struct {
				name, sql string
				args      []any
				rows      int
			}{
				{"claim", lockPasswordChangeOutputLegacyAttributionClaimSQL, []any{variant.key}, variant.claimRows},
				{"original-journal", lockPasswordChangeOutputLegacyAttributionSQL,
					[]any{variant.tenant, variant.key, variant.subject, passwordChangeInputPreparationIdentity[:]}, variant.journalRows},
				{"installed-admission-guard", guard, []any{variant.key, variant.tenant, variant.subject}, variant.guardRows},
			} {
				// Stage calls pgx directly, not the Work scalar binary encoder.
				// Describe the unchanged SQL without selecting parameter OIDs.
				describe := f.native.begin(t)
				description, err := describe.Conn().Prepare(f.native.ctx, "", query.sql)
				if err != nil {
					t.Fatal("describe native SQL with inferred parameter types", query.name, err)
				}
				if len(description.ParamOIDs) != len(query.args) {
					t.Fatal("described native parameter count changed", query.name)
				}
				mode := describe.Conn().Config().DefaultQueryExecMode
				if err := describe.Rollback(f.native.ctx); err != nil {
					t.Fatal(err)
				}
				t.Logf("query=%s actual_SQL=%s described_parameter_OIDs=%v execution_mode=%v", query.name, query.sql, description.ParamOIDs, mode)
				for i, arg := range query.args {
					t.Logf("query=%s parameter=%d Go_binding=%T inferred_OID=%d", query.name, i+1, arg, description.ParamOIDs[i])
				}
				for sample := range 4 {
					tx := f.native.begin(t)
					var wire []byte
					err := tx.QueryRow(f.native.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query.sql, query.args...).Scan(&wire)
					var plans []scimStandaloneMappingPlan
					if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode legacy point lookup plan", query.name, err)
					}
					if plans[0].Plan.ActualRows != float64(query.rows) {
						t.Fatal("legacy plan returned a different exact row count", query.name, plans[0].Plan.ActualRows)
					}
					assertPasswordChangeOutputLegacyAttributionPlan(t, plans[0].Plan)
					started := time.Now()
					row := tx.QueryRow(f.native.ctx, query.sql, query.args...)
					switch query.name {
					case "claim":
						var tenant, purpose *string
						var retired bool
						err = row.Scan(&tenant, &purpose, &retired)
					case "original-journal":
						var subject *string
						var native, prepared, retained bool
						err = row.Scan(&subject, &native, &prepared, &retained)
					case "installed-admission-guard":
						var one int
						err = row.Scan(&one)
					}
					elapsed := time.Since(started)
					matched := 1
					if errors.Is(err, pgx.ErrNoRows) {
						matched, err = 0, nil
					}
					if err != nil || matched != query.rows {
						t.Fatal("legacy point lookup result changed", query.name, matched, err)
					}
					if err := tx.Rollback(f.native.ctx); err != nil {
						t.Fatal(err)
					}
					if sample > 0 {
						t.Logf("query=%s warm_sample=%d inferred_OIDs=%v execution_mode=%v matched=%d server_ms=%g client_read=%s root_shared_hit=%g root_shared_read=%g plan=%s",
							query.name, sample, description.ParamOIDs, mode, matched, plans[0].ExecutionTime, elapsed,
							plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, wire)
					}
				}
			}
		})
	}
	// Measure the owning API as well: its claim/root/consumer locks precede
	// the journal update and its trigger. Rollback keeps each sample identical.
	for sample := range 4 {
		tx := f.native.begin(t)
		started := time.Now()
		got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(f.native.ctx, tx, f.scope, f.original, f.selection)
		elapsed := time.Since(started)
		if err != nil || got != UserAnonymizePasswordChangeOutputLegacyAttributionStaged {
			t.Fatal("owning exact-original operation failed", err)
		}
		if err := tx.Rollback(f.native.ctx); err != nil {
			t.Fatal(err)
		}
		if sample > 0 {
			t.Logf("owning_API_warm_sample=%d stage_before_rollback=%s", sample, elapsed)
		}
	}
	f.assertOriginal(t, f.native.pool.Raw(), false)
}

func assertPasswordChangeOutputLegacyAttributionPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		switch node.Relation {
		case "commands", "identity_command_id_claims", "request_key_mappings":
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			keyed := strings.Contains(node.IndexCond, "command_id")
			if node.Relation == "commands" {
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "purpose")
			}
			if !indexed || !keyed ||
				node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("legacy lookup escaped original point key: relation=%s node=%s index=%s rows=%g removed=%g loops=%g",
					node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		case "users", "user_anonymize_cascades", "user_anonymize_consumers":
			// These existing admission dimensions remain tiny in this fixture;
			// do not misrepresent their plans as production-scale evidence.
			if (node.ActualRows+node.Removed)*node.ActualLoops > 64 {
				t.Error("legacy guard exceeded fixture admission work bound", node.Relation)
			}
		case "":
		default:
			t.Error("legacy lookup queried unrelated relation", node.Relation)
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if root.SharedHits+root.SharedReads > 256 {
		t.Error("legacy point lookup exceeded 256 shared-buffer accesses")
	}
}
