//go:build integration

package postgres

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgtype"
)

// This proves the new kernel SQL/cutoff boundary with native opaque preparation
// custody, not subject authentication or Password consumer composition.
func TestUserAnonymizePhoneResetRequestHistoricalInputQueriesAtScale(t *testing.T) {
	ctx, pool := phonePreparationProvenanceDatabase(t)
	base := PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 16, ValidationVersion: 17}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history)
	owner := &legacyPhonePreparationParticipant{}
	c := phonePreparationCoordinator(t, pool, false, owner)
	intent, _ := identity.NewRequestIntent(nil)
	originals := make(map[string][]byte)
	for _, tenant := range []string{"dense-historical", "sparse-historical"} {
		scope := RequestKeyScope{TenantID: identity.TenantID(tenant), ActorID: "native-initiator", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
		key, _ := identity.NewIdempotencyKey([]byte(tenant))
		binding, input, err := c.ResolvePreparedRequestKey(ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
		clear(input)
		if err != nil {
			t.Fatal("allocate native original before cutoff", err)
		}
		originals[tenant], err = base64.RawURLEncoding.Strict().DecodeString(string(binding.Admission.CommandID))
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `WITH roots AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('01'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n%100=0 THEN 'sparse-historical' ELSE 'dense-historical' END,
 'identity.unrelated',decode(repeat('03',32),'hex'),1,decode('a0','hex') FROM generate_series(1,6000) n
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM roots;
INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT 'phone-provenance',CASE WHEN n%100=0 THEN 'sparse-historical' ELSE 'dense-historical' END,
 'native-initiator','service-account','POST','identity.unrelated',decode(lpad(to_hex(n),64,'0'),'hex'),
 decode('01'||lpad(to_hex(n),30,'0'),'hex'),decode(repeat('03',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,6000) n;
 ANALYZE identity.request_key_mappings; ANALYZE identity.request_key_namespaces;
 ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands`); err != nil {
		t.Fatal("populate skewed neighboring native mappings and journal keys", err)
	}
	history, err = (PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: base, Version: 18}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installPhonePreparationProvenanceHistory(t, ctx, pool, history[len(history)-1:])
	var engine, indexes, columns string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('request_key_mappings','identity_command_id_claims','commands')),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity'
 AND table_name IN ('request_key_mappings','request_key_namespaces','identity_command_id_claims','commands'))`).Scan(&engine, &indexes, &columns); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s indexes=%s columns=%s; mappings=6002 claims=6000 journals=6000; 5941 dense and 61 sparse mappings; 5940 dense and 60 sparse claims/journals; namespace rows=1", engine, indexes, columns)
	t.Log("New query incremental cost, no predecessor. Native bytea/string driver binding types under custom/generic parameter plans; one discarded warmup and three warm samples, read-only EXPLAIN with row locks rolled back. Excludes setup/pool acquisition, cold cache, commit/durability and production load. Cutoff catalog probe is part of each measured transaction. Opaque native kernel preparation does not establish Password authentication or complete consumer admission cost; those are separately exercised by the real consumer.")
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, tc := range []struct {
			name, tenant string
			key          []byte
			matched      bool
		}{
			{"dense-hit", "dense-historical", originals["dense-historical"], true},
			{"sparse-hit", "sparse-historical", originals["sparse-historical"], true},
			{"foreign-tenant", "other-historical", originals["dense-historical"], false},
			{"missing-origin", "dense-historical", bytes.Repeat([]byte{0xf0}, 16), false},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				for sample := range 4 {
					func() {
						tx, err := pool.Raw().Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(ctx) }()
						if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
							t.Fatal(err)
						}
						started := time.Now()
						if err := requireHistoricalPhoneInputCutoff(ctx, tx); err != nil {
							var actual string
							_ = tx.QueryRow(ctx, `SELECT pg_catalog.pg_get_triggerdef(oid) FROM pg_catalog.pg_trigger WHERE tgrelid='identity.request_key_mappings'::regclass AND tgname='request_key_mapping_phone_reset_preparation_cutoff'`).Scan(&actual)
							t.Fatalf("native cutoff was not recognized: %v; actual=%s expected=%s", err, actual, historicalPhoneCutoffDefinition())
						}
						cutoffElapsed := time.Since(started)
						args := []any{tc.key, tc.tenant, "phone-provenance"}
						statement, err := tx.Conn().Prepare(ctx, "", userAnonymizePhoneResetRequestHistoricalInputObservationSQL)
						if err != nil || len(statement.ParamOIDs) != len(args) {
							t.Fatal("prepare exact original-input projection", err)
						}
						codecs := pgtype.NewMap()
						types := make([]string, len(args))
						for i, arg := range args {
							types[i] = fmt.Sprintf("%T", arg)
							if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
								t.Fatal("encode actual driver binding", i, err)
							}
						}
						var raw []byte
						started = time.Now()
						if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePhoneResetRequestHistoricalInputObservationSQL, args...).Scan(&raw); err != nil {
							t.Fatal("measure exact original-input projection", err)
						}
						elapsed := time.Since(started)
						var plan []struct{ Plan phonePreparationRootPlanNode }
						if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 || !boundedHistoricalPhoneInputPointPlan(plan[0].Plan, tc.matched) {
							t.Fatalf("unbounded original-input point plan: %v %s", err, raw)
						}
						if sample != 0 {
							t.Logf("sample=%d SQL=%s typed_bindings=%v native_OIDs=%v cutoff_client=%s projection_client_explain=%s plan=%s", sample, userAnonymizePhoneResetRequestHistoricalInputObservationSQL, types, statement.ParamOIDs, cutoffElapsed, elapsed, raw)
						}
					}()
				}
			})
		}
	}
}

// Mapping traversal must be the global command-ID point lookup, not a dense
// tenant scan hidden behind a one-row result. The other native key checks may
// execute zero times when an earlier exact match is absent.
func boundedHistoricalPhoneInputPointPlan(root phonePreparationRootPlanNode, matched bool) bool {
	want := 0.0
	if matched {
		want = 1
	}
	if root.Rows != want || root.Loops != 1 {
		return false
	}
	found := false
	var visit func(phonePreparationRootPlanNode) bool
	visit = func(n phonePreparationRootPlanNode) bool {
		if n.Relation == "request_key_mappings" {
			found = true
			if n.Node != "Index Scan" || n.Index != "request_key_mappings_command_id_key" || !strings.Contains(n.Condition, "command_id =") ||
				n.Rows+n.Removed+n.Rechecked > 1 || n.Loops > 1 || n.Searches != nil && *n.Searches > 1 {
				return false
			}
		}
		if n.Relation == "identity_command_id_claims" || n.Relation == "commands" {
			if n.Node != "Index Scan" && n.Node != "Index Only Scan" || !strings.Contains(n.Condition, "command_id =") || n.Rows+n.Removed+n.Rechecked > 1 || n.Loops > 1 {
				return false
			}
		}
		for _, child := range n.Plans {
			if !visit(child) {
				return false
			}
		}
		return true
	}
	return visit(root) && found
}
