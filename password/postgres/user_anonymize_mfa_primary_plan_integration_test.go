//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func probeUserAnonymizeMFAPrimaryQueries(t *testing.T, ctx context.Context, pool *database.Pool, scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, proof identity.CommandID, command []byte, digest [32]byte) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal(err)
	}
	// Distractors are storage-only and rolled back. The measured row and
	// immutable consumer selection come from the original native challenge.
	if _, err := tx.Exec(ctx, populateMFAPrimaryPlanSQL, string(scope.TenantID)); err != nil {
		t.Fatal("populate unrelated MFA primary and retention rows", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE identity_password.mfa_primary_records;
 ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers`); err != nil {
		t.Fatal(err)
	}
	const purpose = "identity.password.signin"
	key := []any{string(proof), string(scope.TenantID), string(scope.UserID), command, purpose}
	read := []any{key[1], key[3], key[2], maximumSigninRecordBytes, key[0], key[4]}
	lock := append(append([]any(nil), key...), maximumSigninRecordBytes)
	disposed := append(append([]any(nil), key...), digest[:])
	erase := append(append([]any(nil), key...), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		selection.Contract.Version, selection.Contract.Fingerprint[:], strconv.FormatUint(selection.RetentionPolicyVersion, 10), digest[:])
	var engine string
	if err := tx.QueryRow(ctx, "SHOW server_version").Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s, 2,048 unrelated primary rows and consumer admissions, genuine target; warm rollback-only point plans", engine)
	measureOne := func(name, sql string, sample int, args []any, match bool, tables ...string) {
		t.Helper()
		if _, err := tx.Exec(ctx, "SAVEPOINT mfa_primary_plan"); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT mfa_primary_plan; RELEASE SAVEPOINT mfa_primary_plan"); err != nil {
				t.Error("restore original custody in point probe", err)
			}
		}()
		description, err := tx.Prepare(ctx, "mfa_primary_plan_"+name, sql)
		if err != nil {
			t.Fatal("prepare the exact storage query", err)
		}
		start := time.Now()
		var wire []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&wire); err != nil {
			t.Fatal("measure the exact bounded storage operation", err)
		}
		client := time.Since(start)
		var plan []struct {
			Plan          signinRecordPointPlan
			ExecutionTime float64 `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
			t.Fatal("decode the measured storage plan", err)
		}
		for _, table := range append([]string{"mfa_primary_records"}, tables...) {
			point := plan[0].Plan.relation(table)
			if point == nil || point.Loops > 1 || point.Rows+point.Removed > 1 ||
				(point.Loops != 0 && (!strings.HasPrefix(point.Node, "Index") || point.Index == "")) ||
				(match && (point.Loops != 1 || point.Rows != 1 || point.Removed != 0)) ||
				(!match && table == "mfa_primary_records" && (point.Loops != 1 || point.Rows != 0)) {
				t.Fatalf("%s exceeded the exact-key work bound in %s: %+v", name, table, point)
			}
			t.Logf("%s %s index=%s rows=%g removed=%g loops=%g", name, table, point.Index, point.Rows, point.Removed, point.Loops)
		}
		t.Logf("%s sample=%d parameter OIDs=%v; shared hit=%d read=%d; server=%gms client=%s",
			name, sample+1, description.ParamOIDs, plan[0].Plan.SharedHits, plan[0].Plan.SharedReads, plan[0].ExecutionTime, client)
	}
	measure := func(name, sql string, args []any, match bool, tables ...string) {
		t.Helper()
		t.Logf("%s SQL=%s", name, sql)
		for sample := range 3 {
			measureOne(name, sql, sample, args, match, tables...)
		}
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	missingCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(missing))
	if err != nil {
		t.Fatal(err)
	}
	measure("retained_baseline", baselineMFAPrimaryHistorySQL, read, true)
	measure("retained_read", readMFASigninHistorySQL, read, true)
	measure("retained_absent", readMFASigninHistorySQL, []any{key[1], missingCommand, key[2], maximumSigninRecordBytes, string(missing), key[4]}, false)
	measure("lock", lockUserAnonymizeMFAPrimaryRecordSQL, lock, true)
	measure("erase", eraseUserAnonymizeMFAPrimaryRecordSQL, erase, true)
	missingLock := append([]any(nil), lock...)
	missingLock[0], missingLock[3] = string(missing), missingCommand
	measure("lock_absent", lockUserAnonymizeMFAPrimaryRecordSQL, missingLock, false)
	missingErase := append([]any(nil), erase...)
	missingErase[0], missingErase[3] = string(missing), missingCommand
	measure("erase_absent", eraseUserAnonymizeMFAPrimaryRecordSQL, missingErase, false)
	// Exercise the exact historical query after a real guarded mutation; the
	// outer rollback preserves the retained state for functional assertions.
	if tag, err := tx.Exec(ctx, eraseUserAnonymizeMFAPrimaryRecordSQL, erase...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("stage the genuine target for historical plan measurement", err)
	}
	measure("disposed_read", readMFASigninHistorySQL, read, true)
	measure("marker_read", readDisposedMFASigninHistorySQL, disposed, true, "user_anonymize_cascades", "user_anonymize_consumers")
	missingMarker := append([]any(nil), disposed...)
	missingMarker[0], missingMarker[3] = string(missing), missingCommand
	measure("marker_absent", readDisposedMFASigninHistorySQL, missingMarker, false, "user_anonymize_cascades", "user_anonymize_consumers")
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("release the complete storage-only point probe", err)
	}
}

// Exact predecessor on the ordinary signed-record path.
const baselineMFAPrimaryHistorySQL = `SELECT CASE WHEN octet_length(record)<=$4 THEN record ELSE ''::bytea END,record_digest FROM identity_password.mfa_primary_records WHERE tenant_id=$1 AND purpose=$6 AND command_id=$2 AND user_id=$3 AND proof_id=$5`

const populateMFAPrimaryPlanSQL = `WITH corpus AS (
 SELECT 'mfa-plan-user-'||n AS user_id,
 decode(lpad(to_hex(n),32,'0'),'hex') AS original,
 decode(lpad(to_hex(n+100000),32,'0'),'hex') AS anonymize
 FROM generate_series(71000,73047) n
), users AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT $1,user_id,'active',1 FROM corpus
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT id,$1,purpose,decode(repeat('08',32),'hex'),1,decode('09','hex') FROM corpus
 CROSS JOIN LATERAL (VALUES(original,'identity.password.signin'),(anonymize,'identity.user.anonymize')) k(id,purpose)
 RETURNING command_id,tenant_id,purpose
), journals AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims
), primaries AS (
 INSERT INTO identity_password.mfa_primary_records(proof_id,tenant_id,user_id,command_id,purpose,record_digest,record)
 SELECT translate(rtrim(encode(original,'base64'),'='),'+/','-_'),$1,user_id,original,'identity.password.signin',
 decode(repeat('09',32),'hex'),decode('09','hex') FROM corpus
), cascades AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,
 manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,
 before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,
 trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT $1,translate(rtrim(encode(anonymize,'base64'),'='),'+/','-_'),1,user_id,anonymize,'identity.user.anonymize',
 'identity-lifecycle-consumers-v1',decode(repeat('09',32),'hex'),1,2,1,2,1,2,false,1,1,
 lpad(encode(anonymize,'hex'),64,'a'),'identity.anonymization_requested.v1',1,transaction_timestamp(),
 transaction_timestamp()+interval '1 hour','pending' FROM corpus RETURNING tenant_id,cascade_id,generation
)
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
SELECT tenant_id,cascade_id,generation,0,'identity/password',1,decode(repeat('09',32),'hex') FROM cascades`
