//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestTeamSelectionObservationQueryPlanAtScale(t *testing.T) {
	f := teamSelectionObservationDatabase(t)
	// Retain the native domains, row width, checks and all existing indexes.
	// LIKE omits FKs; this measures the read, not migration or writer behavior.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE SCHEMA team_observation_plan;
 CREATE TABLE team_observation_plan.sessions (LIKE session_store.sessions INCLUDING ALL);
 CREATE TABLE team_observation_plan.families (LIKE session_store.families INCLUDING ALL);
 CREATE TABLE team_observation_plan.team_selections (LIKE session_store.team_selections INCLUDING ALL)`); err != nil {
		t.Fatal(err)
	}
	template := teamSelectionObservationSource(t, "plan-dense", "ordinary-000001")
	spec, err := template.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err := encodeRecord(template)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH corpus AS (
 SELECT CASE WHEN g<=19800 THEN 'plan-dense' ELSE 'plan-sparse' END tenant_id,
        CASE WHEN g<=19800 THEN g ELSE g-19800 END ordinal FROM generate_series(1,20000) g
 ), identities AS (
 SELECT tenant_id,ordinal,'ordinary-'||lpad(ordinal::text,6,'0') session_id,
        'family-'||lpad(ordinal::text,6,'0') family_id FROM corpus
 )
 INSERT INTO team_observation_plan.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 SELECT tenant_id,session_id,'user-a',family_id,2,3,'active',ordinal,$3,$2,
 jsonb_set(jsonb_set($1::jsonb||jsonb_build_object('TenantID',tenant_id,'SessionID',session_id,'FamilyID',family_id),
 '{Lookup,KeyVersion}',to_jsonb(ordinal)),'{Authentication,Proof,Tenant}',to_jsonb(tenant_id))
 FROM identities`, pgx.QueryExecModeExec, string(payload), expiry, spec.Lookup.Sum[:]); err != nil {
		t.Fatal("populate native-width isolated dense and sparse session populations", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO team_observation_plan.families
 (tenant_id,family_id,user_id,version,state,issued_at)
 SELECT tenant_id,family_id,user_id,3,'active',$1 FROM team_observation_plan.sessions`,
		pgx.QueryExecModeExec, spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO team_observation_plan.team_selections
 (tenant_id,session_id,session_version,preference_version,organization_id,team_id)
 SELECT tenant_id,session_id,CASE WHEN digest_version%5=3 THEN 1 ELSE 2 END,7,
 CASE WHEN digest_version%5=2 THEN NULL ELSE 'org-a' END,
 CASE WHEN digest_version%5=2 THEN NULL ELSE 'team-a' END
 FROM team_observation_plan.sessions WHERE digest_version%5<>0;
 ANALYZE team_observation_plan.sessions;
 ANALYZE team_observation_plan.families;
 ANALYZE team_observation_plan.team_selections`); err != nil {
		t.Fatal(err)
	}
	repository, err := NewRepository(f.pool, Config{Schema: "team_observation_plan", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	query := teamSelectionObservationSQL(repository.schema)
	var engine, columns, indexes string
	var dense, sparse, families, preferences int
	var averageBytes float64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT count(*) FROM team_observation_plan.sessions WHERE tenant_id='plan-dense'),
 (SELECT count(*) FROM team_observation_plan.sessions WHERE tenant_id='plan-sparse'),
 (SELECT count(*) FROM team_observation_plan.families),
 (SELECT count(*) FROM team_observation_plan.team_selections),
 (SELECT avg(pg_column_size(s)) FROM team_observation_plan.sessions s),
 (SELECT string_agg(c.relname||'.'||a.attname||' '||format_type(a.atttypid,a.atttypmod)||
  CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,
  E'\n' ORDER BY c.relname,a.attnum)
  FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='team_observation_plan' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text,E'\n' ORDER BY i.indexrelid)
  FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='team_observation_plan')`).Scan(&engine, &dense, &sparse, &families, &preferences, &averageBytes, &columns, &indexes); err != nil ||
		dense != 19800 || sparse != 200 || families != 20000 || preferences != 16000 {
		t.Fatal("unexpected isolated observation distribution", err)
	}
	conn, err := f.pool.Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	description, err := conn.Conn().Prepare(f.ctx, "", query)
	conn.Release()
	if err != nil {
		t.Fatal("describe native observation parameter OIDs", err)
	}
	t.Logf("engine=%s; native parameter OIDs=%v; native Go binding types=[string string]; dense_sessions=%d sparse_sessions=%d families=%d preferences=%d average_session_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, description.ParamOIDs, dense, sparse, families, preferences, averageBytes, columns, indexes)
	t.Log("New query has no predecessor baseline. Each ReadTeamSelection executes one joined point SELECT, including pool acquisition, native record reconstruction and exact-original comparison. Measurements include that owning read plus separate EXPLAIN executions with the same string bindings. Synthetic native-width storage establishes bounded indexed work at this scale, not production representativeness, cold-cache or concurrent behavior. Caller authentication, membership checks and HTTP latency are excluded; no planner settings are forced.")
	for _, tenant := range []identity.TenantID{"plan-dense", "plan-sparse"} {
		for _, test := range []struct {
			name, id string
			revision uint64
			team     string
		}{
			{"selected", "ordinary-000001", 7, "team-a"},
			{"explicit none", "ordinary-000002", 7, ""},
			{"former generation", "ordinary-000003", 7, ""},
			{"absent preference", "ordinary-000005", 0, ""},
			{"absent session", "ordinary-999999", 0, ""},
		} {
			t.Run(string(tenant)+"/"+test.name, func(t *testing.T) {
				original := teamSelectionObservationSource(t, tenant, test.id)
				present := test.name != "absent session"
				if present {
					stored, err := repository.Get(f.ctx, tenant, test.id)
					if err != nil {
						t.Fatal("decode native-width synthetic original", err)
					}
					original = stored.Session
				}
				args := []any{string(tenant), test.id}
				t.Logf("SQL=%s; synthetic bindings=%v; native Go types=[%T %T]", query, args, args[0], args[1])
				var slowestRead, slowestExplain time.Duration
				var maximumServer, maximumBlocks float64
				for sample := range 4 {
					started := time.Now()
					got, err := repository.ReadTeamSelection(f.ctx, original)
					elapsed := time.Since(started)
					if !present {
						var forbidden identity.ForbiddenError
						if !errors.As(err, &forbidden) || got != (TeamSelectionObservation{}) {
							t.Fatal("absent original was not denied", err)
						}
					} else if err != nil || got.PreferenceVersion != test.revision || got.Selection.TenantID != tenant || got.Selection.SessionID != test.id || got.Selection.SessionVersion != 2 || got.Selection.TeamID != test.team ||
						(test.team == "" && got.Selection.OrganizationID != "") || (test.team != "" && got.Selection.OrganizationID != "org-a") {
						t.Fatal("owning observation read changed its result at scale", err)
					}
					bounded, stop := context.WithTimeout(f.ctx, 2*time.Second)
					var encoded []byte
					started = time.Now()
					err = f.pool.Raw().QueryRow(bounded, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&encoded)
					explainElapsed := time.Since(started)
					stop()
					if err != nil {
						t.Fatal("measure exact observation SQL and native bindings", err)
					}
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode native observation plan", err)
					}
					plan := plans[0].Plan
					inspectTeamSelectionObservationPlan(t, plan)
					wantRows := float64(0)
					if present {
						wantRows = 1
					}
					if plan.ActualRows*plan.ActualLoops != wantRows {
						t.Fatal("instrumented observation query returned another cardinality")
					}
					if sample != 0 {
						slowestRead = max(slowestRead, elapsed)
						slowestExplain = max(slowestExplain, explainElapsed)
						maximumServer = max(maximumServer, plans[0].ExecutionTime)
						maximumBlocks = max(maximumBlocks, plan.SharedHitBlocks+plan.SharedReadBlocks)
						t.Logf("warm_sample=%d exact_json_plan=%s", sample, encoded)
					}
				}
				t.Logf("one discarded warmup, three sequential warm samples; maximum owning read=%s explain round trip=%s server execution=%.3fms root shared blocks=%g", slowestRead, slowestExplain, maximumServer, maximumBlocks)
			})
		}
	}
}

func inspectTeamSelectionObservationPlan(t *testing.T, root adminRevokePairQueryPlan) {
	t.Helper()
	for _, relation := range []string{"sessions", "families", "team_selections"} {
		inspectAdminRevokeAllQueryPlan(t, root, relation, 1)
	}
	var visit func(adminRevokePairQueryPlan)
	visit = func(node adminRevokePairQueryPlan) {
		if node.Relation != "" && node.Index != "" {
			key := "session_id"
			if node.Relation == "families" {
				key = "family_id"
			}
			if !strings.Contains(node.IndexCondition, key) {
				t.Error("observation scan lost its complete point key", node.Relation, node.IndexCondition)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if root.SharedHitBlocks+root.SharedReadBlocks > 64 {
		t.Error("three exact indexed observation probes exceeded 64 inclusive shared-buffer accesses")
	}
}
