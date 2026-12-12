//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Reuse the phone-output fixture's admission, installed histories and plan
// harness. These new declarations and opaque inputs prove SQL cost only, not
// real phone issuance; Password's native producer owns that separate proof.
func probeUserAnonymizePhoneResetRequestInputQueries(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, markerID identity.CommandID, selection UserAnonymizePhoneResetRequestInputSelection) {
	t.Helper()
	marker, err := base64.RawURLEncoding.Strict().DecodeString(string(markerID))
	if err != nil || len(marker) != 16 {
		t.Fatal("decode admitted phone input marker", err)
	}
	corpusTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(corpusTx) }()
	if _, err := corpusTx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	keys := RequestKeyMigrationSource{Base: MigrationSource{}, Version: 31}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 32}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 33, ValidationVersion: 34}
	change := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 35}
	history, err := (UserAnonymizeSignupInputMigrationSource{Base: change, Version: 36}).Load(ctx)
	if err != nil {
		t.Fatal("load unchanged input guard prerequisites", err)
	}
	phoneHistory, err := (UserAnonymizePhoneResetRequestInputMigrationSource{Version: 37}).Load(ctx)
	if err != nil {
		t.Fatal("load exact phone input guard", err)
	}
	for _, step := range append(history, phoneHistory...) {
		if step.Version() >= 31 {
			if _, err := corpusTx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install rollback-isolated phone input query history", step.Name(), err)
			}
		}
	}
	syntheticKey := func(prefix byte, ordinal uint64) []byte {
		key := make([]byte, 16)
		key[0] = prefix
		binary.BigEndian.PutUint64(key[8:], ordinal)
		return key
	}
	key := syntheticKey(8, 1)
	original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	_, command, _ := riskReservationFixture(t, &riskReservationProbe{})
	spec, _ := command.Feature()
	spec.Binding.CommandID, spec.Binding.ActorKind = original, authorization.SubjectServiceAccount
	spec.Binding.TenantID, spec.Binding.UserID = scope.TenantID, scope.UserID
	_, final := phoneResetRequestPlanFixture(t)
	final.RiskEvidence.Tenant, final.RiskEvidence.Subject = string(scope.TenantID), string(scope.UserID)
	final.RiskEvidence.ConsumerCommandID = string(original)
	final.CapabilityIssuance.Grants[0].CapabilityID = "phone-input-query-target"
	final.Audits[0].BindingDigest = securityAuditScopeDigest(spec.Binding, &spec.Operation, final.SubjectType, spec.Binding.RecordID, audit.ActorService, "identity-feature-audit-binding-v1")
	claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
	if err != nil {
		t.Fatal("prepare separate synthetic phone input declaration", err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(spec.Binding, fingerprint, final)
	if err != nil {
		t.Fatal("freeze separate synthetic phone input plan", err)
	}
	if _, err := corpusTx.Exec(ctx, `INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES('phone-input-query-fixture',decode(repeat('04',32),'hex'));
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('09'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN $1 ELSE 'phone-input-query-sparse' END,
 $3,decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) n
 UNION ALL SELECT $4::bytea,$1,$3,$5::bytea,1,$6::bytea RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),
 1,'committed',decode('a0','hex'),now(),CASE WHEN command_id=$4::bytea THEN $7::bytea ELSE decode('a0','hex') END,
 2,1,1,decode(repeat('5a',64),'hex') FROM claims;
INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,origin_command_id,origin_fingerprint,origin_generation,subject_id)
SELECT CASE WHEN n<=3960 THEN $1 ELSE 'phone-input-query-sparse' END,'identity.phone.password-reset-complete',1,
 decode('09'||lpad(to_hex(n),62,'0'),'hex'),'input-query-grant-'||n,
 rtrim(translate(encode(decode('09'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 decode(repeat('01',32),'hex'),1,CASE WHEN n=3959 THEN 'phone-input-query-other-user'
 WHEN n<=3960 THEN $2 ELSE 'phone-input-query-user' END FROM generate_series(1,4000) n;
INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,origin_command_id,origin_fingerprint,origin_generation,subject_id)
 VALUES($1,'identity.phone.password-reset-complete',1,decode(repeat('08',32),'hex'),'phone-input-query-target',$8,$5::bytea,1,$2);
INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
SELECT 'phone-input-query-fixture',CASE WHEN n<=3960 THEN $1 ELSE 'phone-input-query-sparse' END,
 $9,'service-account','POST',$3,decode('09'||lpad(to_hex(n),62,'0'),'hex'),decode('09'||lpad(to_hex(n),30,'0'),'hex'),
 decode(repeat('01',32),'hex'),1,decode('a0','hex'),$10::bytea,decode(repeat('07',64),'hex') FROM generate_series(1,4000) n
UNION ALL SELECT 'phone-input-query-fixture',$1,$9,'service-account','POST',$3,decode(repeat('08',32),'hex'),$4::bytea,
 decode(repeat('01',32),'hex'),1,decode('a0','hex'),$10::bytea,decode(repeat('07',64),'hex');
ANALYZE identity.request_key_mappings; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;
ANALYZE public.capability_identity_one_use; ANALYZE identity.users;
ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), phoneResetRequestOutputPurpose,
		key, fingerprint[:], claim.safeFields, wire, string(original), string(spec.Binding.ActorID), phoneResetRequestInputIdentity[:]); err != nil {
		t.Fatal("populate rollback-isolated unrelated phone mappings, grants and exact synthetic target", err)
	}
	var engine, columns, indexes string
	var mappings, commands, claims, grants int
	if err := corpusTx.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','request_key_mappings'),('identity','commands'),('identity','identity_command_id_claims'),
 ('identity','users'),('identity','user_anonymize_cascades'),('identity','user_anonymize_consumers'),('public','capability_identity_one_use'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','request_key_mappings'),('identity','commands'),('identity','identity_command_id_claims'),
 ('identity','users'),('identity','user_anonymize_cascades'),('identity','user_anonymize_consumers'),('public','capability_identity_one_use'))),
 (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.identity_command_id_claims),(SELECT count(*) FROM public.capability_identity_one_use)`).Scan(
		&engine, &columns, &indexes, &mappings, &commands, &claims, &grants); err != nil || mappings != 4001 || commands != 4003 || claims != 4003 || grants != 4002 {
		t.Fatal("unexpected populated phone input query context", mappings, commands, claims, grants, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s mappings=%d commands=%d claims=%d grants=%d added_dense=3960 added_sparse=40 synthetic_target=1 input_bytes=64 output_bytes=64", engine, columns, indexes, mappings, commands, claims, grants)
	t.Log("New input statements; no predecessor. Actual source SQL, native binary text/bytea bindings and ordinary planner. One separately reported initial sample and three warm samples. Corpus/schema are uncommitted in one disposable transaction; every trial rolls back a savepoint. Guarded UPDATE and Stage include installed triggers; nested statements are extracted from their actual source with typed OLD/NEW/local substitutions. Tiny admission tables and synthetic declarations prove bounded populated kernel work, not genuine phone issuance, cold-cache/concurrent/commit-durability behavior, production-scale cost or full-worker throughput.")

	admissionAt := strings.Index(phoneResetRequestInputDispositionSQL, "SELECT a.user_id,k.fingerprint,c.generation INTO admitted_user,original_fingerprint,original_generation")
	grantAt := strings.Index(phoneResetRequestInputDispositionSQL, "FOR origin IN SELECT g.origin_fingerprint,g.origin_generation")
	if admissionAt < 0 || grantAt < 0 {
		t.Fatal("actual phone input trigger lookups not found")
	}
	admissionSQL, _, found := strings.Cut(phoneResetRequestInputDispositionSQL[admissionAt:], ";")
	if !found {
		t.Fatal("actual phone input admission lookup is unterminated")
	}
	admissionSQL = strings.NewReplacer(" INTO admitted_user,original_fingerprint,original_generation", "", "OLD.tenant_id", "$1::text", "OLD.command_id", "$2::bytea", "OLD.route_id", "$3::text", "NEW.request_preparation_erased_by", "$4::bytea").Replace(admissionSQL)
	grantSQL, _, found := strings.Cut(phoneResetRequestInputDispositionSQL[grantAt+len("FOR origin IN "):], "\n LOOP")
	if !found {
		t.Fatal("actual phone input grant lookup is unterminated")
	}
	grantSQL = strings.NewReplacer("OLD.tenant_id", "$1::text", "OLD.command_id", "$2::bytea", "admitted_user", "$3::text").Replace(grantSQL)
	trialParent := corpusTx
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := trialParent.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	codecs := pgtype.NewMap()
	probe := func(t *testing.T, sql string, args []any, want int, write bool) {
		t.Helper()
		values, oids, formats, err := encodeWorkParameters(codecs, args)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SQL=%s binding_OIDs=%v binding_formats=%v", sql, oids, formats)
		for sample := range 4 {
			tx := begin(t)
			started := time.Now()
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			explainElapsed := time.Since(started)
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode actual populated phone input query plan", err)
			}
			plan := plans[0]
			assertPhoneResetRequestInputQueryBound(t, plan.Plan)
			if !write && plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
				t.Fatal("phone input query selected another scope", plan.Plan.ActualRows, want)
			}
			if sample > 0 && plan.Plan.SharedHits+plan.Plan.SharedReads > 256 {
				t.Error("warm phone input point query exceeded 256 root shared-buffer accesses")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			tx = begin(t)
			started = time.Now()
			actual := 0
			if write {
				tag, err := tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil).Close()
				if err != nil {
					t.Fatal("execute guarded phone input point update", err)
				}
				actual = int(tag.RowsAffected())
			} else {
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil))
				for rows.Next() {
					if _, err := rows.Values(); err != nil {
						t.Fatal(err)
					}
					actual++
				}
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
			}
			elapsed := time.Since(started)
			if actual != want {
				t.Fatal("actual phone input query returned or changed another scope", actual, want)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if sample <= 1 {
				t.Logf("sample=%d actual_plan=%s", sample, wire)
			}
			t.Logf("sample=%d initial=%t returned_or_changed=%d server_ms=%g client_explain=%s actual_query_client=%s root_shared_hit=%g root_shared_read=%g", sample, sample == 0, actual, plan.ExecutionTime, explainElapsed, elapsed, plan.Plan.SharedHits, plan.Plan.SharedReads)
		}
	}
	for _, variant := range []struct {
		name, tenant, user string
		key                []byte
		want               int
	}{
		{"dense-target", string(scope.TenantID), string(scope.UserID), key, 1},
		{"sparse", "phone-input-query-sparse", "phone-input-query-user", syntheticKey(9, 4000), 1},
		{"absent", string(scope.TenantID), string(scope.UserID), syntheticKey(9, 5000), 0},
		{"other-tenant", "phone-input-query-sparse", string(scope.UserID), key, 0},
		{"other-subject", string(scope.TenantID), "phone-input-query-other-user", key, 0},
		{"other-target-original", string(scope.TenantID), string(scope.UserID), syntheticKey(9, 3959), 0},
	} {
		t.Run("point-lock/"+variant.name, func(t *testing.T) {
			probe(t, lockUserAnonymizePhoneResetRequestInputSQL, []any{variant.tenant, variant.key, variant.user, base64.RawURLEncoding.EncodeToString(variant.key)}, variant.want, false)
		})
		t.Run("trigger-grant/"+variant.name, func(t *testing.T) {
			probe(t, grantSQL, []any{variant.tenant, variant.key, variant.user}, variant.want, false)
		})
	}
	for _, variant := range []struct {
		name, tenant string
		key          []byte
		want         int
	}{
		{"target", string(scope.TenantID), key, 1},
		{"absent", string(scope.TenantID), syntheticKey(9, 5000), 0},
		{"other-tenant", "phone-input-query-sparse", key, 0},
	} {
		t.Run("guarded-update/"+variant.name, func(t *testing.T) {
			probe(t, eraseUserAnonymizePhoneResetRequestInputSQL, []any{variant.tenant, variant.key, phoneResetRequestInputIdentity[:], marker}, variant.want, true)
		})
		t.Run("trigger-admission/"+variant.name, func(t *testing.T) {
			probe(t, admissionSQL, []any{variant.tenant, variant.key, phoneResetRequestOutputPurpose, marker}, variant.want, false)
		})
	}
	for _, variant := range []struct {
		name string
		id   identity.CommandID
		want UserAnonymizePhoneResetRequestInputStatus
	}{
		{"matching-target", original, UserAnonymizePhoneResetRequestInputStaged},
		{"absent", identity.CommandID(base64.RawURLEncoding.EncodeToString(syntheticKey(9, 5000))), UserAnonymizePhoneResetRequestInputAbsent},
		{"other-target-original", identity.CommandID(base64.RawURLEncoding.EncodeToString(syntheticKey(9, 3959))), UserAnonymizePhoneResetRequestInputAbsent},
	} {
		t.Run("native-stage/"+variant.name, func(t *testing.T) {
			for sample := range 4 {
				tx := begin(t)
				started := time.Now()
				got, err := StageUserAnonymizePhoneResetRequestInputErasure(ctx, tx, scope, selection, variant.id)
				elapsed := time.Since(started)
				if err != nil || got.Status != variant.want {
					t.Fatal("populated native phone input operation failed", got.Status, err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				t.Logf("sample=%d initial=%t actual_stage_client=%s status=%d rollback=true", sample, sample == 0, elapsed, got.Status)
			}
		})
	}
	t.Run("native-stage/other-subject", func(t *testing.T) {
		for sample := range 4 {
			tx := begin(t)
			other := scope
			other.UserID = "phone-input-query-other-user"
			started := time.Now()
			got, err := StageUserAnonymizePhoneResetRequestInputErasure(ctx, tx, other, selection, original)
			elapsed := time.Since(started)
			if !errors.As(err, new(identity.ForbiddenError)) || got != (UserAnonymizePhoneResetRequestInputResult{}) {
				t.Fatal("different subject obtained input work", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			t.Logf("sample=%d initial=%t denied_stage_client=%s rollback=true", sample, sample == 0, elapsed)
		}
	})
	t.Run("disposed-receipt-point-read", func(t *testing.T) {
		disposed := begin(t)
		got, err := StageUserAnonymizePhoneResetRequestInputErasure(ctx, disposed, scope, selection, original)
		if err != nil || got.Status != UserAnonymizePhoneResetRequestInputStaged {
			t.Fatal("stage exact original before disposed receipt point plans", err)
		}
		trialParent = disposed
		defer func() {
			trialParent = corpusTx
			_ = rollbackPreparation(disposed)
		}()
		for _, variant := range []struct {
			name, namespace, actor string
			key                    []byte
			want                   int
		}{
			{"matching-target", "phone-input-query-fixture", string(spec.Binding.ActorID), key, 1},
			{"absent", "phone-input-query-fixture", string(spec.Binding.ActorID), syntheticKey(9, 5000), 0},
			{"wrong-namespace", "other-phone-input-namespace", string(spec.Binding.ActorID), key, 0},
			{"wrong-actor", "phone-input-query-fixture", "other-phone-input-actor", key, 0},
		} {
			t.Run(variant.name, func(t *testing.T) {
				probe(t, queryPhoneResetRequestInputDispositionSQL, []any{string(scope.TenantID), variant.key,
					variant.namespace, phoneResetRequestInputIdentity[:], bytes.Repeat([]byte{1}, 32), int64(1), variant.actor}, variant.want, false)
			})
		}
	})
	if err := corpusTx.Rollback(ctx); err != nil {
		t.Fatal("restore phone output fixture after input query trials", err)
	}
}

func assertPhoneResetRequestInputQueryBound(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			work := (node.ActualRows + node.Removed) * node.ActualLoops
			switch node.Relation {
			case "request_key_mappings", "commands", "identity_command_id_claims", "capability_identity_one_use":
				indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
				if !indexed || node.IndexCond == "" || work > 2 || node.ActualLoops > 1 {
					t.Errorf("phone input query escaped point access: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
				}
			case "users", "user_anonymize_cascades", "user_anonymize_consumers":
				if work > 28 || node.ActualLoops > 1 {
					t.Errorf("tiny admission fixture exceeded its 28-row consumer bound: %+v", node)
				}
			default:
				t.Errorf("unexpected native phone input relation %s", node.Relation)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
}
