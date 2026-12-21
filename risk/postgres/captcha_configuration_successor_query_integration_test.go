//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func configurationSuccessorSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, change *CaptchaSiteConfigurationChange, command []byte) string {
	t.Helper()
	args := append(change.site.siteArgs()[:2], command)
	var snapshot string
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(c) FROM identity.commands c WHERE command_id=$3),
 (SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE command_id=$3),
 (SELECT to_jsonb(s) FROM risk_store.captcha_site_authority s WHERE tenant_id=$1 AND site_id=$2),
 (SELECT count(*) FROM audit.records),(SELECT count(*) FROM public.identity_outbox_bindings))::text`, args...).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func captchaSuccessorEvidencePool(t *testing.T, ctx context.Context, original *database.Pool) *database.Pool {
	t.Helper()
	pool, err := database.Connect(ctx, database.Config{DSN: original.Raw().Config().ConnConfig.ConnString(), MaxConns: 1, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = original.Raw().Config().ConnConfig.Database
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `SET log_parameter_max_length=0; SET log_statement='all'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	return pool
}

// Opt-in evidence uses a bounded synthetic distribution, not real commands as a
// benchmark workload. Only the real fixture site is behavioral acceptance data;
// copied linkage on other synthetic sites models index cardinality, not valid
// execution/recovery outcomes. Coordinator claims are created only by Coordinator.
func measureCaptchaSuccessorQueries(t *testing.T, ctx context.Context, pool *database.Pool, executor *CaptchaSiteConfigurationChangeExecutor) {
	t.Helper()
	c := executor.executor.owner.(*CaptchaSiteConfigurationChange)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO risk_store.captcha_site_authority(tenant_id,site_id,provider,site,api_profile,configuration_version,revision,enabled,verifier_key_version,verifier_binding,configuration_command_id,configuration_event_id)
 SELECT s.tenant_id,decode(lpad(to_hex(g),32,'0'),'hex'),s.provider,'query-site-'||g,s.api_profile,s.configuration_version,s.revision,s.enabled,s.verifier_key_version,s.verifier_binding,s.configuration_command_id,s.configuration_event_id
 FROM risk_store.captcha_site_authority s CROSS JOIN generate_series(100000,129999)g WHERE s.tenant_id=$1 AND s.site_id=$2`, c.site.siteArgs()[:2]...); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO risk_store.captcha_configuration_effects(tenant_id,site_id,command_id,event_id,after_revision,verifier_key_version,verifier_binding)
 SELECT tenant_id,site_id,configuration_command_id,configuration_event_id,2,verifier_key_version,verifier_binding FROM risk_store.captcha_site_authority WHERE site LIKE 'query-site-%';
 ANALYZE risk_store.captcha_site_authority; ANALYZE risk_store.captcha_configuration_effects`); err != nil {
		t.Fatal(err)
	}
	var version, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version()`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='risk_store' AND tablename IN('captcha_site_authority','captcha_configuration_effects')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Log(version)
	t.Log(indexes)
	t.Log("synthetic site rows30001/effects30000; one dense tenant, exact composite unique keys; warmed sequential native samples, no concurrent load; per-site effects bounded to2")
	benchID, _ := identity.NewCommandID()
	benchCommand, err := executor.Prepare(ctx, benchID)
	if err != nil {
		t.Fatal(err)
	}
	benchPlan, err := executor.executor.plan(benchCommand)
	if err != nil {
		t.Fatal(err)
	}
	benchSpec, benchEvent, _, err := c.decode(benchCommand)
	if err != nil {
		t.Fatal(err)
	}
	reservation, result, err := executor.executor.coordinator.ReserveCommand(ctx, benchSpec.Binding, benchCommand, benchPlan)
	if err != nil || reservation == (kernel.Reservation{}) || result.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("ordinary synthetic benchmark claim", err)
	}
	// This separate pending claim supplies an authentic FK for rolled-back SQL
	// measurements only. No feature result or participant effect is committed.
	raw, _ := base64.RawURLEncoding.DecodeString(string(benchID))
	eid, _ := base64.RawURLEncoding.DecodeString(string(benchEvent))
	args := append(c.site.siteArgs(), int64(c.before.Version), c.before.Commitment[:])
	lockSQL := `SELECT configuration_command_id,configuration_event_id FROM ` + c.site.schema + captchaConfigurationSuccessorLockSQL
	var priorCommand, priorEvent []byte
	if err := pool.Raw().QueryRow(ctx, lockSQL, args...).Scan(&priorCommand, &priorEvent); err != nil {
		t.Fatal(err)
	}
	effectArgs := append(c.site.siteArgs()[:2], priorCommand, priorEvent, int64(c.before.Version), c.before.Commitment[:], raw, eid, int64(c.after.Version), c.after.Commitment[:])
	casArgs := append(append([]any(nil), args...), c.after.Commitment[:], raw, eid)
	effectSQL := `INSERT INTO ` + c.site.schema + captchaConfigurationSuccessorEffectsSQL
	casSQL := `UPDATE ` + c.site.schema + captchaConfigurationSuccessorCASSQL
	lookupSQL := `SELECT after_revision,verifier_key_version,verifier_binding,event_id FROM ` + c.site.schema + `.captcha_configuration_effects WHERE tenant_id=$1 AND site_id=$2 AND command_id=$3 FOR SHARE`
	lookupArgs := append(c.site.siteArgs()[:2], raw)
	readerSQL := `SELECT revision::text FROM ` + c.site.schema + `.captcha_site_authority WHERE tenant_id=$1 AND site_id=$2 AND provider=$3 AND site=$4 AND api_profile=$5 AND configuration_version=$6 AND enabled AND revision IN(2,3) AND verifier_key_version=$7 AND verifier_binding=$8`
	readerArgs := append(c.site.siteArgs(), int64(c.after.Version), c.after.Commitment[:])
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []struct {
		sql  string
		args []any
	}{{lockSQL, args}, {effectSQL, effectArgs}, {casSQL, casArgs}, {lookupSQL, lookupArgs}, {readerSQL, readerArgs}, {readerSQL + ` FOR SHARE`, readerArgs}} {
		types := make([]string, len(query.args))
		for i, arg := range query.args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("executed native SQL:%s; driver types:%s", query.sql, strings.Join(types, ","))
		var plan []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query.sql, query.args...).Scan(&plan); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		logCaptchaSuccessorPlan(t, plan)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	times := make([]time.Duration, 0, 9)
	for range 9 {
		started := time.Now()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, lockSQL, args...).Scan(&priorCommand, &priorEvent); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if tag, err := tx.Exec(ctx, effectSQL, effectArgs...); err != nil || tag.RowsAffected() != 2 {
			_ = tx.Rollback(ctx)
			t.Fatal("bounded effect insertion", err)
		}
		if tag, err := tx.Exec(ctx, casSQL, casArgs...); err != nil || tag.RowsAffected() != 1 {
			_ = tx.Rollback(ctx)
			t.Fatal("bounded selected CAS", err)
		}
		var revision int16
		var key int64
		var binding, event []byte
		if err := tx.QueryRow(ctx, lookupSQL, lookupArgs...).Scan(&revision, &key, &binding, &event); err != nil || revision != 3 {
			_ = tx.Rollback(ctx)
			t.Fatal("bounded original effect lookup", err)
		}
		var current string
		if err := tx.QueryRow(ctx, readerSQL, readerArgs...).Scan(&current); err != nil || current != "3" {
			_ = tx.Rollback(ctx)
			t.Fatal("bounded selected primary reader", err)
		}
		if err := tx.QueryRow(ctx, readerSQL+` FOR SHARE`, readerArgs...).Scan(&current); err != nil || current != "3" {
			_ = tx.Rollback(ctx)
			t.Fatal("bounded selected Work reader", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		times = append(times, time.Since(started))
	}
	slices.Sort(times)
	t.Logf("9 repeated native lock+two effects+CAS+lookup+two selected reads+rollback samples median:%s max:%s; no retained benchmark effects", times[4], times[8])
	for _, missing := range []struct {
		name string
		args []any
	}{{"missing exact site", append([]any(nil), args...)}, {"missing tenant", append([]any(nil), args...)}} {
		if missing.name == "missing exact site" {
			missing.args[1] = make([]byte, 16)
		} else {
			missing.args[0] = "BgYGBgYGBgYGBgYGBgYGBg"
		}
		var plan []byte
		if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+lockSQL, missing.args...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		t.Log(missing.name)
		logCaptchaSuccessorPlan(t, plan)
	}
	var missingEffect []byte
	if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+lookupSQL, lookupArgs...).Scan(&missingEffect); err != nil {
		t.Fatal(err)
	}
	t.Log("missing exact original effect after rolled-back measurement")
	logCaptchaSuccessorPlan(t, missingEffect)
}

// A plan's literal Index Cond/Filter can contain restricted keyed bindings.
// Retain structure, rows, buffers and timings only; never print raw plan JSON.
func logCaptchaSuccessorPlan(t *testing.T, raw []byte) {
	t.Helper()
	var plan any
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	var safe func(any) any
	safe = func(value any) any {
		switch value := value.(type) {
		case []any:
			out := make([]any, len(value))
			for i, entry := range value {
				out[i] = safe(entry)
			}
			return out
		case map[string]any:
			out := map[string]any{}
			for _, key := range []string{"Plan", "Plans", "Node Type", "Relation Name", "Index Name", "Actual Rows", "Actual Loops", "Rows Removed by Filter", "Shared Hit Blocks", "Shared Read Blocks", "Planning Time", "Execution Time", "Trigger Name", "Triggers", "Calls", "Time"} {
				if entry, ok := value[key]; ok {
					out[key] = safe(entry)
				}
			}
			return out
		default:
			return value
		}
	}
	encoded, err := json.Marshal(safe(plan))
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(encoded))
}
