//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	"github.com/jackc/pgx/v5"
)

type usageQuery struct {
	sql  string
	args []any
}

func TestUsageNativePointQueriesOnRepresentativeKeys(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	installUsage(t, f)
	installMetadataPages(t, f, false)
	configuration := metadataPolicy(t, f.config, metadataConsumerPolicy{base: &baselineEvaluator{}})
	ordinary, err := apikeypg.NewService(f.pool, configuration)
	if err != nil {
		t.Fatal(err)
	}
	record, request := usageKey(t, f, ordinary)
	// Bounded planner-only volume uses genuine schema/owner and copied canonical
	// metadata. These deterministic synthetic digests are never authenticated.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.keys(tenant_id,configuration_id,key_id,user_id,pepper_version,lookup_digest,record)
 SELECT tenant_id,configuration_id,'usage-plan-'||lpad(n::text,22,'0'),user_id,pepper_version,
 decode(md5(n::text)||md5(n::text),'hex'),convert_to(replace(convert_from(record,'UTF8'),$3,'usage-plan-'||lpad(n::text,22,'0')),'UTF8')
 FROM identity_api_keys.keys CROSS JOIN generate_series(1,20000) n
 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, record.ConfigurationID, string(record.ID)); err != nil {
		t.Fatal("bounded native usage planner keys", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.usage(tenant_id,configuration_id,key_id,last_used_at,minimum_interval_us)
 SELECT tenant_id,configuration_id,key_id,$2,3600000000 FROM identity_api_keys.keys
 WHERE tenant_id=$1 AND key_id LIKE 'usage-plan-%'`, baselineTenant, time.Now().UTC().Truncate(time.Microsecond)); err != nil {
		t.Fatal("bounded usage planner rows", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity_api_keys.keys; ANALYZE identity_api_keys.usage`); err != nil {
		t.Fatal(err)
	}
	observer, _ := apikey.NewUsageObserver(time.Hour)
	configuration.Usage = &observer
	selected, err := apikeypg.NewService(f.pool, configuration)
	if err != nil {
		t.Fatal(err)
	}
	var authenticatedAt time.Time
	var originalGeneration string
	for sample := range 2 {
		for _, profile := range []struct {
			name    string
			service *apikeypg.Service
		}{{"default", ordinary}, {"selected", selected}} {
			request.AttemptID = apikey.VerificationAttemptID(commandID(t))
			started := time.Now()
			out, err := profile.service.VerifyAndConsume(f.ctx, request)
			elapsed := time.Since(started)
			if err != nil || out.Result == nil {
				t.Fatal("actual native verification", profile.name, sample, err)
			}
			var at time.Time
			var generation string
			rowErr := f.pool.Raw().QueryRow(f.ctx, `SELECT last_used_at,xmin::text FROM identity_api_keys.usage WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, string(baselineTenant), record.ConfigurationID, string(record.ID)).Scan(&at, &generation)
			if profile.name == "default" && sample == 0 {
				if !errors.Is(rowErr, pgx.ErrNoRows) {
					t.Fatal("default native verification created usage", rowErr)
				}
			} else if rowErr != nil {
				t.Fatal("native usage observation missing", rowErr)
			} else if profile.name == "selected" && sample == 0 {
				authenticatedAt, originalGeneration = at, generation
				if !at.Equal(out.Result.VerifiedAt) {
					t.Fatal("first physical usage observation changed native time")
				}
			} else if !at.Equal(authenticatedAt) || generation != originalGeneration {
				t.Fatal("default or coalesced native use rewrote usage")
			}
			t.Logf("actual native %s sample%d client=%s usage_row_present=%t physical_generation=%s", profile.name, sample, elapsed, rowErr == nil, generation)
		}
	}
	if out, err := selected.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: record.ID}); err != nil || out.Record.LastUsedAt.IsZero() {
		t.Fatal("actual point usage projection", err)
	}
	// Work uses direct PgConn.ExecParams, outside pgx QueryTracer. These exact
	// owner constants and the owner's scalar/array Go types measure the SQL
	// shapes directly; physical xmin above proves native write suppression.
	// This is not a statement-count trace of the native transaction.
	t.Log("measurement limit: exact owner SQL/bindings and physical native row effects; direct Work statement counts are not captured")
	pointArgs := []any{string(baselineTenant), record.ConfigurationID, string(record.ID)}
	writeArgs := append(slices.Clone(pointArgs), authenticatedAt, observer.MinimumInterval().Microseconds())
	list, err := selected.List(f.ctx, apikey.ListRequest{Authentication: f.caller, Limit: 200})
	if err != nil || len(list.Records) != 200 {
		t.Fatal("selected usage must preserve public 200-record native List", len(list.Records), err)
	}
	configurations, keys := make([]string, len(list.Records)), make([]string, len(list.Records))
	for i, item := range list.Records {
		if item.LastUsedAt.IsZero() {
			t.Fatal("200-record native List omitted selected usage", i)
		}
		configurations[i], keys[i] = item.ConfigurationID, string(item.ID)
	}
	queries := []usageQuery{
		{apikeypg.LookupUsageSQLForTest, pointArgs},
		{apikeypg.PersistUsageSQLForTest, writeArgs},
		{apikeypg.ProjectUsageSQLForTest, []any{string(baselineTenant), configurations, keys}},
	}
	var engine string
	var volume int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM identity_api_keys.usage)`).Scan(&engine, &volume); err != nil || volume != 20001 {
		t.Fatal("representative native usage context", err)
	}
	t.Logf("PostgreSQL=%s usage_rows=%d; tenant/config/key PK, timestamptz observation, bigint microseconds, identity.directory_id text domains", engine, volume)
	columns, err := f.pool.Raw().Query(f.ctx, `SELECT attname,format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid='identity_api_keys.usage'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for columns.Next() {
		var name, kind string
		if err := columns.Scan(&name, &kind); err != nil {
			columns.Close()
			t.Fatal(err)
		}
		t.Logf("actual usage column %s %s", name, kind)
	}
	err = columns.Err()
	columns.Close()
	if err != nil {
		t.Fatal(err)
	}
	fresh := metadataIssue(t, f, ordinary, f.caller, "usage-plan-first-write")
	physical := func(key string) (time.Time, string) {
		t.Helper()
		var at time.Time
		var generation string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT last_used_at,xmin::text FROM identity_api_keys.usage WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, string(baselineTenant), record.ConfigurationID, key).Scan(&at, &generation); err != nil {
			t.Fatal("physical observation after measured owner SQL", err)
		}
		return at, generation
	}
	for _, query := range queries {
		kinds := make([]string, len(query.args))
		for i, arg := range query.args {
			kinds[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("exact owner SQL=%s binding_types=%v", query.sql, kinds)
		for sample := range 2 {
			usageExplain(t, f, query.sql, query.args, fmt.Sprintf("actual query sample%d", sample))
		}
		if strings.HasPrefix(query.sql, "SELECT last_used_at") {
			missing := slices.Clone(query.args)
			missing[2] = "absent-usage-key"
			usageExplain(t, f, query.sql, missing, "point no-match")
		} else if strings.HasPrefix(query.sql, "INSERT") {
			if at, generation := physical(string(record.ID)); !at.Equal(authenticatedAt) || generation != originalGeneration {
				t.Fatal("coalesced measured upsert physically rewrote usage")
			}
			initial := slices.Clone(query.args)
			initial[2] = string(fresh.ID)
			usageExplain(t, f, query.sql, initial, "new-key first observation insert")
			if at, _ := physical(string(fresh.ID)); !at.Equal(authenticatedAt) {
				t.Fatal("measured first observation did not insert original time")
			}
			due := slices.Clone(query.args)
			due[3] = due[3].(time.Time).Add(time.Hour)
			usageExplain(t, f, query.sql, due, "due exact interval update")
			dueAt, dueGeneration := physical(string(record.ID))
			if !dueAt.Equal(due[3].(time.Time)) || dueGeneration == originalGeneration {
				t.Fatal("measured due observation did not physically advance")
			}
			mismatch := slices.Clone(due)
			mismatch[3] = dueAt.Add(time.Hour)
			mismatch[4] = int64(1)
			usageExplain(t, f, query.sql, mismatch, "mismatched interval cannot update")
			if at, generation := physical(string(record.ID)); !at.Equal(dueAt) || generation != dueGeneration {
				t.Fatal("mismatched interval physically rewrote usage")
			}
		} else {
			missing := slices.Clone(query.args)
			missing[0] = "absent-usage-tenant"
			usageExplain(t, f, query.sql, missing, "bounded page no observations")
		}
	}
}

func usageExplain(t *testing.T, f nativeConsumerFixture, sql string, args []any, label string) {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, "EXPLAIN(ANALYZE,BUFFERS,WAL) "+sql, args...)
	if err != nil {
		t.Fatal("actual parameterized usage plan", label, err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s:\n%s", label, plan.String())
}
