//go:build integration

package mfapostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func TestTrustedDeviceCompletionBoundedQueriesPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	foreign := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "query-other-owner")
	otherTenant := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "query-other-owner")
	sparse := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-c", "query-sparse-owner")
	denseTemplate := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "query-other-owner", foreign, "deployment-a", "revoked", 1)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "query-other-owner", otherTenant, "deployment-a", "revoked", 1)
	sparseTemplate := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-c", "query-sparse-owner", sparse, "deployment-a", "revoked", 1)
	historical := trustedDeviceRevokeStoreCommand(t, f, "tenant-a", "identity.mfa.trusted-device-revoke")
	denseOrigin := trustedDeviceRevokeStoreCommand(t, f, "tenant-a", "identity.mfa.totp-verify")
	sparseOrigin := trustedDeviceRevokeStoreCommand(t, f, "tenant-c", "identity.mfa.totp-verify")
	policy, err := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keys := make(map[uint32]session.TrustedDeviceLookupKey)
	for version := uint32(1); version <= 16; version++ {
		key, err := session.NewTrustedDeviceLookupKey(version, []byte(fmt.Sprintf("completion-query-independent-key-%02d", version)))
		if err != nil {
			t.Fatal(err)
		}
		keys[version] = key
	}
	engine, err := NewTrustedDeviceCompletion(TrustedDeviceCompletionConfig{Deployment: "deployment-a", SessionSchema: "fixture_session", Policy: policy, LookupKeys: keys, CurrentKeyVersion: 16, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	seedTrustedDeviceRevokeQueryLoad(t, f.ctx, tx, historical, time.Now().UTC().Truncate(time.Microsecond))
	seedTrustedDeviceCompletionFactorHistory(t, f.ctx, tx)
	originalUsers, originalAuthorities := seedTrustedDeviceCompletionOwnerLoad(t, f.ctx, tx)
	for _, target := range []struct {
		name, tenant, user, template string
		origin                       []byte
		version                      uint32
	}{
		{"dense-retained", "tenant-a", "storage-owner", string(denseTemplate.DeviceID), denseOrigin, 1},
		{"sparse-current", "tenant-c", "query-sparse-owner", string(sparseTemplate.DeviceID), sparseOrigin, 16},
	} {
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		_, args, err := engine.completionLookup(identity.TenantID(target.tenant), identity.UserID(target.user), token)
		if err != nil {
			t.Fatal(err)
		}
		digest := args[5+2*(int(target.version)-1)].([]byte)
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		const insert = `INSERT INTO identity_mfa.trusted_devices(
tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
SELECT tenant_id,user_id,$3,deployment,'active',1,$4,$5,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,$6,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority
FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND device_id=$2`
		if tag, err := tx.Exec(f.ctx, insert, target.tenant, target.template, string(id), int64(target.version), digest, target.origin); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed exact retained-key lookup without rewriting immutable identity", err)
		}
		if _, err := tx.Exec(f.ctx, `ANALYZE identity_mfa.trusted_devices;
ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.factor_authorities;
ANALYZE identity.users; ANALYZE identity.commands`); err != nil {
			t.Fatal("refresh all probed relation statistics before fixed-corpus measurements", err)
		}
		for _, keyCount := range []int{1, 16} {
			selectedKeys := keys
			if keyCount == 1 {
				selectedKeys = map[uint32]session.TrustedDeviceLookupKey{target.version: keys[target.version]}
			}
			selected := *engine
			selected.config.LookupKeys = selectedKeys
			if keyCount == 1 {
				selected.config.CurrentKeyVersion = target.version
			}
			statement, bindings, err := selected.completionLookup(identity.TenantID(target.tenant), identity.UserID(target.user), token)
			if err != nil || len(bindings) != 4+2*keyCount {
				t.Fatal("use active retained-key binder at exact key-ring boundary", err)
			}
			missingToken, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			_, missingBindings, err := selected.completionLookup(identity.TenantID(target.tenant), identity.UserID(target.user), missingToken)
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				for _, partition := range []string{"hit", "absent-tenant", "absent-digest"} {
					t.Run(fmt.Sprintf("%s/keys-%d/%s/%s", target.name, keyCount, mode, partition), func(t *testing.T) {
						readArgs := append([]any(nil), bindings...)
						lockArgs := []any{target.tenant, target.user, string(id), "deployment-a", int64(target.version), digest, "fixture_session"}
						want := 1
						if partition == "absent-tenant" {
							readArgs[1], lockArgs[0], want = "query-absent-tenant", "query-absent-tenant", 0
						} else if partition == "absent-digest" {
							digestPosition := 5 + 2*(int(target.version)-1)
							if keyCount == 1 {
								digestPosition = 5
							}
							readArgs, lockArgs[5], want = missingBindings, missingBindings[digestPosition], 0
						}
						measureTrustedDeviceCompletionPoint(t, f.ctx, tx, mode, statement, readArgs, want, keyCount, false, partition == "absent-tenant")
						measureTrustedDeviceCompletionPoint(t, f.ctx, tx, mode, trustedDeviceCompletionLockSQL, lockArgs, want, 1, true, partition == "absent-tenant")
					})
				}
			}
		}
	}
	var databaseVersion, columns, indexes string
	var total, dense, sparseCount int
	var factors, retiredFactors, denseFactors, foreignFactors, sparseFactors int
	var users, authorities, addedUsers, addedAuthorities int
	if err := tx.QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns WHERE (table_schema='identity_mfa' AND table_name IN('trusted_devices','totp_factors','factor_authorities')) OR (table_schema='identity' AND table_name IN('users','commands'))),
(SELECT string_agg(indexdef,E'\n' ORDER BY schemaname,indexname) FROM pg_indexes WHERE (schemaname='identity_mfa' AND tablename IN('trusted_devices','totp_factors','factor_authorities')) OR (schemaname='identity' AND tablename IN('users','commands'))),
(SELECT count(*) FROM identity_mfa.trusted_devices),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-a'),
(SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id='tenant-c'),
(SELECT count(*) FROM identity_mfa.totp_factors),
(SELECT count(*) FROM identity_mfa.totp_factors WHERE state=3),
(SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a'),
(SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-b'),
(SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-c'),
(SELECT count(*) FROM identity.users),
(SELECT count(*) FROM identity_mfa.factor_authorities),
(SELECT count(*) FROM identity.users WHERE user_id LIKE 'completion-owner-%'),
(SELECT count(*) FROM identity_mfa.factor_authorities WHERE user_id LIKE 'completion-owner-%')`).Scan(&databaseVersion, &columns, &indexes, &total, &dense, &sparseCount, &factors, &retiredFactors, &denseFactors, &foreignFactors, &sparseFactors, &users, &authorities, &addedUsers, &addedAuthorities); err != nil || total != 7307 || dense != 5804 || sparseCount != 2 {
		t.Fatal("unexpected representative completion corpus", err, total, dense, sparseCount)
	}
	if factors != 12292 || retiredFactors != 12288 || denseFactors != 8194 || foreignFactors != 3073 || sparseFactors != 1025 {
		t.Fatal("unexpected native factor-history distribution", factors, retiredFactors, denseFactors, foreignFactors, sparseFactors)
	}
	if addedUsers != 8192 || addedAuthorities != 8192 || users != originalUsers+addedUsers || authorities != originalAuthorities+addedAuthorities {
		t.Fatal("unexpected native owner/authority distribution", originalUsers, originalAuthorities, users, authorities, addedUsers, addedAuthorities)
	}
	t.Logf("engine=%s columns=%s indexes=%s devices=%d dense_tenant=%d sparse_tenant=%d factors=%d retired_storage_history=%d current_factors=%d factor_dense_tenant=%d factor_foreign_tenant=%d factor_sparse_tenant=%d", databaseVersion, columns, indexes, total, dense, sparseCount, factors, retiredFactors, factors-retiredFactors, denseFactors, foreignFactors, sparseFactors)
	t.Logf("users=%d original_users=%d authorities=%d original_authorities=%d added_native_owners=%d added_authorities=%d; added owner distribution=dense_tenant:6144,foreign_tenant:1536,sparse_tenant:512; added authorities have zero current factors", users, originalUsers, authorities, originalAuthorities, addedUsers, addedAuthorities)
	t.Log("New query incremental cost only: one exact prospective read (1 or 16 retained-key probes) and one exact lock; no result pagination applies. Four direct samples and one instrumented cached plan per case; setup, pool acquisition, authentication, session creation, commit durability, cold-cache and concurrent-load effects are excluded. Rows are storage-only fixtures, not authenticated logins; rollback owns all bulk additions. Conditions and binding values are deliberately not logged.")
}

func seedTrustedDeviceCompletionOwnerLoad(t *testing.T, ctx context.Context, tx pgx.Tx) (int, int) {
	t.Helper()
	var originalUsers, originalAuthorities int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity_mfa.factor_authorities)`).Scan(&originalUsers, &originalAuthorities); err != nil {
		t.Fatal("observe original native parent volumes before representative owner load", err)
	}
	// These sibling owners preserve native signup/authority custody and have
	// no enrolled factors. They are storage-only load, not authenticated users.
	const prepare = `CREATE TEMP TABLE completion_owner_query_seed ON COMMIT DROP AS
SELECT n,
 CASE WHEN n<=6144 THEN 'tenant-a' WHEN n<=7680 THEN 'tenant-b' ELSE 'tenant-c' END AS tenant,
 'completion-owner-'||n AS owner,
 substring(sha256(convert_to('completion-owner-signup-'||n,'UTF8')) FROM 1 FOR 16) AS origin
FROM generate_series(1,8192) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT origin,tenant,'identity.password.signup',sha256(origin),1,decode('01','hex') FROM completion_owner_query_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
SELECT origin,tenant,'identity.password.signup','committed',1,1,origin,now(),now(),now(),now(),1,'committed',decode('01','hex'),now()
FROM completion_owner_query_seed;
INSERT INTO identity.users(tenant_id,user_id,status,version)
SELECT tenant,owner,CASE WHEN n%10=0 THEN 'suspended' ELSE 'active' END,1 FROM completion_owner_query_seed;`
	if _, err := tx.Exec(ctx, prepare); err != nil {
		t.Fatal("populate rollback-owned native sibling users and signup custody", err)
	}
	const insert = `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
SELECT tenant,owner,1,0,origin,'identity.password.signup' FROM completion_owner_query_seed;`
	if tag, err := tx.Exec(ctx, insert); err != nil || tag.RowsAffected() != 8192 {
		t.Fatal("populate bounded native sibling authorities without current factors", err)
	}
	return originalUsers, originalAuthorities
}

func seedTrustedDeviceCompletionFactorHistory(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	// Retired storage history retains real owner/authority and enrollment
	// command FKs, but is not an authenticated enrollment or factor proof.
	// No secret is copied and the four current factors/authority counts stay
	// unchanged. This transaction owns every added row and its command parent.
	const prepare = `CREATE TEMP TABLE completion_factor_query_seed ON COMMIT DROP AS
SELECT n,
 CASE WHEN n<=8192 THEN 'tenant-a' WHEN n<=11264 THEN 'tenant-b' ELSE 'tenant-c' END AS tenant,
 CASE WHEN n<=8192 THEN 'storage-owner' WHEN n<=11264 THEN 'query-other-owner' ELSE 'query-sparse-owner' END AS owner,
 substring(sha256(convert_to('completion-factor-origin-'||n,'UTF8')) FROM 1 FOR 16) AS origin,
 translate(rtrim(encode(substring(sha256(convert_to('completion-factor-id-'||n,'UTF8')) FROM 1 FOR 16),'base64'),'='),'+/','-_') AS factor
FROM generate_series(1,12288) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT origin,tenant,'identity.mfa.enable',sha256(origin),1,decode('01','hex') FROM completion_factor_query_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
SELECT origin,tenant,'identity.mfa.enable','committed',1,1,origin,now(),now(),now(),now(),1,'committed',decode('01','hex'),now()
FROM completion_factor_query_seed;`
	if _, err := tx.Exec(ctx, prepare); err != nil {
		t.Fatal("populate rollback-owned terminal factor command parents", err)
	}
	const insert = `INSERT INTO identity_mfa.totp_factors(
tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,
encrypted_secret,last_step,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
SELECT original_factor.tenant_id,original_factor.user_id,s.factor,3,original_factor.enrollment_version,2,original_factor.algorithm,original_factor.digits,original_factor.period_seconds,original_factor.skew_steps,original_factor.issuer,
NULL,NULL,s.origin,'identity.mfa.enable',original_factor.created_at,original_factor.enrollment_expires_at,original_factor.confirmed_at
FROM completion_factor_query_seed s
JOIN identity_mfa.totp_factors original_factor ON original_factor.tenant_id=s.tenant AND original_factor.user_id=s.owner AND original_factor.state=2
JOIN identity_mfa.factor_authorities authority ON authority.tenant_id=original_factor.tenant_id AND authority.user_id=original_factor.user_id;`
	if tag, err := tx.Exec(ctx, insert); err != nil || tag.RowsAffected() != 12288 {
		t.Fatal("populate bounded native terminal factor history without changing current factors", err)
	}
}

func measureTrustedDeviceCompletionPoint(t *testing.T, ctx context.Context, tx pgx.Tx, mode, sql string, args []any, expected, lookups int, workBindings, absentTenant bool) {
	t.Helper()
	if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode="+mode); err != nil {
		t.Fatal(err)
	}
	const name = "trusted_completion_query_witness"
	var oids []uint32
	var values [][]byte
	var formats []int16
	if workBindings {
		values, oids, formats = trustedDeviceIssueBinaryBindings(t, args)
		if _, err := tx.Conn().PgConn().Prepare(ctx, name, sql, oids); err != nil {
			t.Fatal("prepare unchanged Work statement with native scalar OIDs", err)
		}
	} else {
		description, err := tx.Prepare(ctx, name, sql)
		if err != nil {
			t.Fatal("prepare active retained-key SQL with production pgx inference", err)
		}
		oids = description.ParamOIDs
	}
	defer func() {
		if err := tx.Conn().Deallocate(ctx, name); err != nil {
			t.Error(err)
		}
	}()
	var samples [4]time.Duration
	for sample := range samples {
		started := time.Now()
		var count int
		if workBindings {
			result := tx.Conn().PgConn().ExecPrepared(ctx, name, values, formats, nil).Read()
			if result.Err != nil {
				t.Fatal("execute native Work binary point query", result.Err)
			}
			count = len(result.Rows)
		} else {
			rows, err := tx.Query(ctx, name, args...)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				count++
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
		}
		samples[sample] = time.Since(started)
		if count != expected {
			t.Fatal("exact native query returned wrong scoped count", count, expected)
		}
	}
	parameters := make([]string, len(args))
	for i := range parameters {
		parameters[i] = fmt.Sprintf("$%d", i+1)
	}
	// Only the diagnostic EXECUTE wrapper uses pgx quoting. The underlying
	// cached statement retains the exact production SQL and parameter OIDs.
	explain := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE " + name + "(" + strings.Join(parameters, ",") + ")"
	var wire []byte
	if err := tx.QueryRow(ctx, explain, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...).Scan(&wire); err != nil {
		t.Fatal("explain exact cached production statement", err)
	}
	defer clear(wire)
	var plans []struct {
		Plan      trustedDeviceCompletionQueryPlan
		Execution float64 `json:"Execution Time"`
		Planning  float64 `json:"Planning Time"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows != float64(expected) {
		t.Fatal("decode cached native point plan or wrong result count", err)
	}
	inspectTrustedDeviceCompletionPoint(t, plans[0].Plan, lookups, workBindings, absentTenant)
	assertTrustedDeviceCompletionProbeBound(t, plans[0].Plan, lookups)
	var custom, generic int64
	if err := tx.QueryRow(ctx, `SELECT custom_plans,generic_plans FROM pg_prepared_statements WHERE name=$1`, name).Scan(&custom, &generic); err != nil || mode == "force_custom_plan" && (custom != 5 || generic != 0) || mode == "force_generic_plan" && (generic != 5 || custom != 0) {
		t.Fatal("measurements did not execute the selected cached-plan mode", err, custom, generic)
	}
	t.Logf("SQL=%s parameter_OIDs=%v Work_binary=%t custom_plans=%d generic_plans=%d first_client=%s warm_client=%v server_ms=%g planning_ms=%g shared_hits=%g shared_reads=%g", sql, oids, workBindings, custom, generic, samples[0], samples[1:], plans[0].Execution, plans[0].Planning, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
}

type trustedDeviceCompletionQueryPlan struct {
	Node        string  `json:"Node Type"`
	Relation    string  `json:"Relation Name"`
	Index       string  `json:"Index Name"`
	Condition   string  `json:"Index Cond"`
	Filter      string  `json:"Filter"`
	JoinFilter  string  `json:"Join Filter"`
	Rows        float64 `json:"Actual Rows"`
	Loops       float64 `json:"Actual Loops"`
	Removed     float64 `json:"Rows Removed by Filter"`
	Rechecked   float64 `json:"Rows Removed by Index Recheck"`
	SharedHits  float64 `json:"Shared Hit Blocks"`
	SharedReads float64 `json:"Shared Read Blocks"`
	Plans       []trustedDeviceCompletionQueryPlan
}

var trustedDeviceCompletionPredicateTokens = regexp.MustCompile(`'(?:[^']|'')*'|"(?:[^"]|"")*"|[A-Za-z_][A-Za-z_0-9$]*`)

func trustedDeviceCompletionPredicateIdentifiers(expression string) map[string]bool {
	identifiers := make(map[string]bool)
	for _, token := range trustedDeviceCompletionPredicateTokens.FindAllString(expression, -1) {
		// EXPLAIN emits SQL literal values in single quotes. Consume them as
		// whole tokens so their content cannot masquerade as an index key.
		if token[0] == '\'' {
			continue
		}
		if token[0] == '"' {
			token = strings.ReplaceAll(token[1:len(token)-1], `""`, `"`)
		} else {
			token = strings.ToLower(token)
		}
		identifiers[token] = true
	}
	return identifiers
}

func TestTrustedDeviceCompletionPredicateIdentifiersMatchExactColumns(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		digest, version  bool
	}{
		{"version-only", `candidate.digest_version = k.digest_version`, false, true},
		{"digest-and-version", `candidate.digest = k.digest AND candidate.digest_version = k.digest_version`, true, true},
		{"quoted-columns", `"candidate"."digest" = k.digest AND "candidate"."digest_version" = k.digest_version`, true, true},
		{"literal-and-longer-identifiers", `candidate.other_digest = 'digest'::text AND candidate.digest_versions = 'digest_version'::text`, false, false},
		{"escaped-literal", `'literal ''digest'' and ''digest_version'''::text = candidate.other_digest`, false, false},
		{"quoted-case-sensitive-name", `"DIGEST" = k.other_digest AND "DIGEST_VERSION" = k.other_version`, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := trustedDeviceCompletionPredicateIdentifiers(test.expression)
			if got["digest"] != test.digest || got["digest_version"] != test.version {
				t.Fatal("predicate identifier matching confused an exact key with another identifier or literal")
			}
		})
	}
}

func inspectTrustedDeviceCompletionPoint(t *testing.T, node trustedDeviceCompletionQueryPlan, lookups int, lock, absentTenant bool) {
	t.Helper()
	columns := func(expression string) []string {
		identifiers := trustedDeviceCompletionPredicateIdentifiers(expression)
		var found []string
		for _, column := range []string{"tenant_id", "user_id", "device_id", "deployment", "digest_version", "digest", "factor_id", "issuing_command_id", "command_id", "purpose", "state"} {
			if identifiers[column] {
				found = append(found, column)
			}
		}
		return found
	}
	if node.Condition != "" || node.Filter != "" || node.JoinFilter != "" {
		t.Logf("predicate_columns node=%s relation=%s index=%s index_keys=%v filter_keys=%v join_keys=%v", node.Node, node.Relation, node.Index, columns(node.Condition), columns(node.Filter), columns(node.JoinFilter))
	}
	if node.Relation != "" && node.Loops > 0 {
		examined := (node.Rows + node.Removed + node.Rechecked) * node.Loops
		maximum := float64(lookups)
		indexed := node.Node == "Index Scan" || node.Node == "Index Only Scan"
		keys := trustedDeviceCompletionPredicateIdentifiers(node.Condition)
		if node.Relation == "trusted_devices" {
			keyed := keys["digest_version"] && keys["digest"]
			if lock {
				keyed = keys["device_id"] || keyed
			}
			// An explicitly absent tenant has an empty tenant-leading index
			// range, regardless of which suffix PostgreSQL chooses for it.
			if absentTenant && keys["tenant_id"] && examined == 0 {
				keyed = true
			}
			if !indexed || !keyed {
				t.Error("device lookup lost its exact digest or device index key", node.Node, node.Index)
			}
		} else if node.Relation == "commands" {
			if !indexed || !keys["command_id"] {
				t.Error("committed origin lookup lost its exact command index key", node.Node, node.Index)
			}
		}
		if examined > maximum {
			t.Errorf("native completion exceeded exact candidate bound: relation=%s access=%s examined=%g bound=%g", node.Relation, node.Node, examined, maximum)
		}
		t.Logf("relation=%s access=%s index=%s rows=%g removed=%g rechecked=%g loops=%g examined=%g", node.Relation, node.Node, node.Index, node.Rows, node.Removed, node.Rechecked, node.Loops, examined)
	}
	for _, child := range node.Plans {
		inspectTrustedDeviceCompletionPoint(t, child, lookups, lock, absentTenant)
	}
}

func assertTrustedDeviceCompletionProbeBound(t *testing.T, root trustedDeviceCompletionQueryPlan, lookups int) {
	t.Helper()
	probes := make(map[string]float64)
	var inspect func(trustedDeviceCompletionQueryPlan)
	inspect = func(node trustedDeviceCompletionQueryPlan) {
		if node.Relation != "" && node.Loops > 0 {
			switch node.Node {
			case "Index Scan", "Index Only Scan", "Seq Scan":
				probes[node.Relation] += node.Loops
			default:
				t.Errorf("native completion used an unverified probe-count representation: relation=%s access=%s", node.Relation, node.Node)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	// Each retained key has one exact unique device lookup; the lock has
	// one selected device. Its unique user, factor and command parents need
	// at most one probe per candidate. Sum sibling scan nodes as well as
	// loops: empty probes do work even when rows*loops rounds down to zero.
	for relation, count := range probes {
		if count > float64(lookups) {
			t.Errorf("native completion repeated exact-key probes beyond candidate scope: relation=%s probes=%g bound=%d", relation, count, lookups)
		}
		t.Logf("native_probe_count relation=%s probes=%g bound=%d", relation, count, lookups)
	}
}
