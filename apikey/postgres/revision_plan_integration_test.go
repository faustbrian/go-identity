//go:build integration

package postgres_test

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

func TestRetainedRevisionNativePointQueriesOnRepresentativeConfigurations(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	ordinary, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	record, request := usageKey(t, f, ordinary)
	installRevisionMigration(t, f)
	configuration := f.config
	currentSpec := configuration.Configuration.Spec()
	currentSpec.Revision++
	configuration.Configuration, err = apikey.NewConfiguration(currentSpec)
	if err != nil {
		t.Fatal(err)
	}
	retainedSpec := f.config.Configuration.Spec()
	retainedSpec.State = apikey.ConfigurationDeprecated
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	configuration.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}
	selected, err := apikeypg.NewService(f.pool, configuration)
	if err != nil {
		t.Fatal(err)
	}
	oldDigest, err := apikeypg.ConfigurationDigestForTest(f.config.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	currentDigest, err := apikeypg.ConfigurationDigestForTest(configuration.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	retainedDigest, err := apikeypg.ConfigurationDigestForTest(retained)
	if err != nil {
		t.Fatal(err)
	}
	// Bounded planner-only rows use actual domains/constraints and a 95% hot
	// tenant. Copied fingerprints are synthetic context, never authentication.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.configurations(tenant_id,configuration_id,configuration_digest,authority_version,enabled)
 SELECT CASE WHEN n%20=0 THEN 'revision-plan-other' ELSE $1 END,'revision-plan-'||lpad(n::text,22,'0'),$2,2,true FROM generate_series(1,20000) n`, string(baselineTenant), currentDigest[:]); err != nil {
		t.Fatal("bounded representative configuration corpus", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.retained_revision(tenant_id,configuration_id,current_revision,current_digest,retained_revision,retained_digest,authority_version,verify_until,enabled)
 SELECT tenant_id,configuration_id,2,$1,1,$2,authority_version,$3,true FROM identity_api_keys.configurations WHERE configuration_id LIKE 'revision-plan-%'`, currentDigest[:], retainedDigest[:], until); err != nil {
		t.Fatal("bounded representative retained corpus", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity_api_keys.configurations; ANALYZE identity_api_keys.retained_revision`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var parents, children, hot int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM identity_api_keys.configurations),(SELECT count(*) FROM identity_api_keys.retained_revision),(SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1)`, string(baselineTenant)).Scan(&engine, &parents, &children, &hot); err != nil || parents != 20001 || children != 20000 || hot != 19000 {
		t.Fatal("representative configuration distribution", err)
	}
	t.Logf("PostgreSQL=%s parent_rows=%d retained_rows=%d hot_tenant_retained=%d other_tenant=1000; no competing runtime; synthetic planner context is not production throughput", engine, parents, children, hot)
	columns, err := f.pool.Raw().Query(f.ctx, `SELECT c.relname,a.attname,format_type(a.atttypid,a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE a.attrelid IN ('identity_api_keys.configurations'::regclass,'identity_api_keys.retained_revision'::regclass) AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for columns.Next() {
		var table, name, kind string
		if err := columns.Scan(&table, &name, &kind); err != nil {
			columns.Close()
			t.Fatal(err)
		}
		t.Logf("actual column %s.%s %s", table, name, kind)
	}
	err = columns.Err()
	columns.Close()
	if err != nil {
		t.Fatal(err)
	}
	indexes, err := f.pool.Raw().Query(f.ctx, `SELECT indexname,indexdef FROM pg_indexes WHERE schemaname='identity_api_keys' AND tablename IN ('configurations','retained_revision') ORDER BY indexname`)
	if err != nil {
		t.Fatal(err)
	}
	for indexes.Next() {
		var name, definition string
		if err := indexes.Scan(&name, &definition); err != nil {
			indexes.Close()
			t.Fatal(err)
		}
		t.Logf("actual index %s %s", name, definition)
	}
	err = indexes.Err()
	indexes.Close()
	if err != nil {
		t.Fatal(err)
	}
	measureNative := func(name string, service *apikeypg.Service) {
		t.Helper()
		for sample := range 2 {
			request.AttemptID = apikey.VerificationAttemptID(commandID(t))
			started := time.Now()
			out, err := service.VerifyAndConsume(f.ctx, request)
			if err != nil || out.Result == nil || out.Result.Record.ID != record.ID {
				t.Fatal("measured actual native verification", name, sample, err)
			}
			t.Logf("actual native %s sample%d client=%s", name, sample, time.Since(started))
		}
	}
	measureNative("ordinary-active-before-adoption", ordinary)
	var epochWire string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, string(baselineTenant), record.ConfigurationID).Scan(&epochWire); err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseUint(epochWire, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	casArgs := []any{string(baselineTenant), record.ConfigurationID, epochWire, oldDigest[:], currentDigest[:], strconv.FormatUint(currentSpec.Revision, 10), strconv.FormatUint(retainedSpec.Revision, 10), retainedDigest[:], until}
	logRevisionBindings(t, apikeypg.MigrateRevisionSQLForTest, casArgs)
	// Each measured positive CAS executes the exact owner SQL on the genuine
	// target in an isolated transaction, then rolls back both rows together.
	for sample := range 2 {
		revisionCASPlan(t, f, casArgs, fmt.Sprintf("exact positive CAS sample%d", sample))
	}
	started := time.Now()
	if err := selected.MigrateConfigurationRevision(f.ctx, baselineTenant, epoch); err != nil {
		t.Fatal("actual native deployment CAS on representative corpus", err)
	}
	t.Logf("actual trusted deployment CAS client=%s", time.Since(started))
	physical := func() (string, string, string) {
		t.Helper()
		var version, parentXmin, childXmin string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.authority_version::text,p.xmin::text,r.xmin::text FROM identity_api_keys.configurations p JOIN identity_api_keys.retained_revision r USING(tenant_id,configuration_id) WHERE p.tenant_id=$1 AND p.configuration_id=$2`, string(baselineTenant), record.ConfigurationID).Scan(&version, &parentXmin, &childXmin); err != nil {
			t.Fatal(err)
		}
		return version, parentXmin, childXmin
	}
	version, parentXmin, childXmin := physical()
	if version != strconv.FormatUint(epoch+1, 10) {
		t.Fatal("actual CAS advanced more than the original authority epoch")
	}
	measureNative("selected-retained-after-adoption", selected)
	for sample := range 2 {
		var conflict identity.ConflictError
		if err := selected.MigrateConfigurationRevision(f.ctx, baselineTenant, epoch); !errors.As(err, &conflict) {
			t.Fatal("replayed deployment CAS was not a no-write conflict", err)
		}
		usageExplain(t, f, apikeypg.MigrateRevisionSQLForTest, casArgs, fmt.Sprintf("installed/stale CAS no-write sample%d", sample))
	}
	if afterVersion, afterParent, afterChild := physical(); afterVersion != version || afterParent != parentXmin || afterChild != childXmin {
		t.Fatal("selected verification/replayed CAS rewrote configuration authority")
	}
	pointArgs := []any{string(baselineTenant), record.ConfigurationID}
	// This parent SELECT is unchanged in the native owner. The new return
	// fence reuses it; the new subordinate statements are exact test aliases.
	const parentSQL = `SELECT authority_version::text,configuration_digest,enabled FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`
	for _, query := range []struct{ label, sql string }{
		{"existing parent authority", parentSQL},
		{"existing final parent lock", parentSQL + ` FOR UPDATE`},
		{"selected exact retained authority", apikeypg.RetainedRevisionSQLForTest},
		{"selected final retained lock", apikeypg.RetainedRevisionSQLForTest + ` FOR SHARE`},
	} {
		logRevisionBindings(t, query.sql, pointArgs)
		for sample := range 2 {
			usageExplain(t, f, query.sql, pointArgs, fmt.Sprintf("%s sample%d", query.label, sample))
		}
		for _, missing := range [][]any{{string(baselineTenant), "absent-revision-config"}, {"absent-revision-tenant", record.ConfigurationID}} {
			usageExplain(t, f, query.sql, missing, query.label+" exact no-match")
		}
	}
	missingCAS := slices.Clone(casArgs)
	missingCAS[0] = "absent-revision-tenant"
	usageExplain(t, f, apikeypg.MigrateRevisionSQLForTest, missingCAS, "CAS absent exact parent")
	t.Log("measurement limit: exact owner SQL/Go bindings, native client observations and physical parent/child xmin; direct Work.ExecParams statement counts are not captured. Fresh retained flow has subordinate read call sites at finite admission (if selected), preparation and return, plus shared child fences at Apply/final check; no unbounded per-key/history loop")
}

func logRevisionBindings(t *testing.T, sql string, args []any) {
	t.Helper()
	kinds := make([]string, len(args))
	for i, arg := range args {
		kinds[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("exact owner SQL=%s binding_types=%v", sql, kinds)
}

func revisionCASPlan(t *testing.T, f nativeConsumerFixture, args []any, label string) {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	rows, err := tx.Query(f.ctx, "EXPLAIN(ANALYZE,BUFFERS,WAL) "+apikeypg.MigrateRevisionSQLForTest, args...)
	if err != nil {
		t.Fatal(label, err)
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
	var count int
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version=$3::identity.version+1`, args[:3]...).Scan(&count); err != nil || count != 1 {
		t.Fatal("measured positive CAS did not atomically install one child", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s; positive parent update+one child insert, rolled back together:\n%s", label, plan.String())
}
