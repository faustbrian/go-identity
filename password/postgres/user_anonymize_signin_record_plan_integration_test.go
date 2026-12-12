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

func probeUserAnonymizeSigninRecordPlans(t *testing.T, ctx context.Context, pool *database.Pool,
	scope kernel.UserAnonymizeCascadeScope, selection UserAnonymizeMaterialSelection, original identity.CommandID,
) {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		t.Fatal("plan probe requires the genuine original signin command")
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
	})
	if err != nil || admission.Held {
		t.Fatal("plan probe requires the lawful current unheld consumer admission", err)
	}
	lockArgs := []any{string(original), string(scope.TenantID), string(scope.UserID), command}
	var purpose string
	var disposed bool
	var cascade, generation, retention *string
	var revision *uint32
	var fingerprint []byte
	if err := tx.QueryRow(ctx, lockUserAnonymizeSigninRecordSQL, lockArgs...).Scan(
		&purpose, &disposed, &cascade, &generation, &revision, &fingerprint, &retention,
	); err != nil || disposed || cascade != nil || generation != nil || revision != nil || fingerprint != nil || retention != nil {
		t.Fatal("plan probe requires the genuine retained original before disposal", err)
	}
	// These are unrelated storage-only distractors, not signed proof or committed
	// signin evidence. The measured target remains the caller's real native row.
	// All fixture inserts and the actual guarded update stay inside rollback.
	if _, err := tx.Exec(ctx, `WITH corpus AS (
 SELECT n,decode(lpad(to_hex(n),32,'0'),'hex') AS command_id,
 CASE WHEN n<8000 THEN $1::text ELSE 'signin-plan-other-tenant' END AS tenant_id
 FROM generate_series(6000,8047) n
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,$3,decode(repeat('08',32),'hex'),1,decode('09','hex') FROM corpus
 RETURNING command_id,tenant_id,purpose
), journals AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims
)
INSERT INTO identity_password.signin_records(proof_id,tenant_id,user_id,command_id,purpose,record)
SELECT translate(rtrim(encode(command_id,'base64'),'='),'+/','-_'),tenant_id,
 CASE WHEN n<7900 THEN $2::text ELSE 'signin-plan-sibling-user' END,command_id,$3,convert_to('synthetic-plan-custody','UTF8')
 FROM corpus`, string(scope.TenantID), string(scope.UserID), purpose); err != nil {
		t.Fatal("populate unrelated and sibling signin custody", err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE identity_password.signin_records;
 ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var population int
	if err := tx.QueryRow(ctx, `SELECT current_setting('server_version'),count(*) FROM identity_password.signin_records`).Scan(&engine, &population); err != nil || population < 2049 {
		t.Fatal("populated signin plan context unavailable", err)
	}
	probeUserAnonymizeSigninRecordOriginPagePlan(t, ctx, tx, scope)
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	missingCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(missing))
	if err != nil {
		t.Fatal(err)
	}
	eraseArgs := append(append([]any(nil), lockArgs...), purpose, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		selection.Contract.Version, selection.Contract.Fingerprint[:], strconv.FormatUint(selection.RetentionPolicyVersion, 10))
	missingLockArgs := []any{string(missing), string(scope.TenantID), string(scope.UserID), missingCommand}
	missingEraseArgs := append([]any(nil), eraseArgs...)
	missingEraseArgs[0], missingEraseArgs[3] = string(missing), missingCommand
	for _, test := range []struct {
		name, sql string
		args      []any
		rows      float64
		erase     bool
	}{
		{"lock_exact", lockUserAnonymizeSigninRecordSQL, lockArgs, 1, false},
		{"lock_absent", lockUserAnonymizeSigninRecordSQL, missingLockArgs, 0, false},
		{"erase_exact", eraseUserAnonymizeSigninRecordSQL, eraseArgs, 1, true},
		{"erase_absent", eraseUserAnonymizeSigninRecordSQL, missingEraseArgs, 0, true},
	} {
		description, err := tx.Prepare(ctx, "signin_record_plan_"+test.name, test.sql)
		if err != nil {
			t.Fatal("prepare the exact native SQL and bindings", err)
		}
		t.Logf("PostgreSQL %s; %d signin rows; %s SQL=%s; proof/tenant/user/command binding types=%T/%T/%T/%T; parameter OIDs=%v",
			engine, population, test.name, test.sql, test.args[0], test.args[1], test.args[2], test.args[3], description.ParamOIDs)
		if test.erase {
			t.Logf("purpose/cascade/generation/contract/fingerprint/retention binding types=%T/%T/%T/%T/%T/%T",
				test.args[4], test.args[5], test.args[6], test.args[7], test.args[8], test.args[9])
		}
		for sample := range 3 {
			if _, err := tx.Exec(ctx, `SAVEPOINT signin_record_plan_sample`); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			var wire []byte
			if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+test.sql, test.args...).Scan(&wire); err != nil {
				t.Fatal("measure the exact admitted native point operation", err)
			}
			elapsed := time.Since(started)
			var plans []struct {
				Plan          signinRecordPointPlan
				ExecutionTime float64 `json:"Execution Time"`
				Triggers      []struct {
					Name  string `json:"Trigger Name"`
					Calls int
				}
			}
			err = json.Unmarshal(wire, &plans)
			clear(wire)
			if err != nil || len(plans) != 1 {
				t.Fatal("decode the measured native signin plan", err)
			}
			point := plans[0].Plan.relation("signin_records")
			if point == nil {
				t.Fatal("signin operation has no observable record access")
			}
			if !point.signinKey() || point.Rows != test.rows || point.Loops > 1 || point.Rows+point.Removed > 1 {
				t.Fatalf("%s did not seek one original: node=%s index=%s rows=%g loops=%g filtered=%g", test.name, point.Node, point.Index, point.Rows, point.Loops, point.Removed)
			}
			if !test.erase {
				journal := plans[0].Plan.relation("commands")
				if journal == nil || journal.Index != "commands_pkey" || journal.Rows > 1 || journal.Loops > 1 ||
					!strings.Contains(journal.Condition, "command_id") || !strings.Contains(journal.Condition, "tenant_id") ||
					!strings.Contains(journal.Condition, "purpose") {
					t.Fatal("original journal lookup did not retain its exact scoped primary key")
				}
			} else if test.rows == 1 {
				guardCalls := 0
				for _, trigger := range plans[0].Triggers {
					if trigger.Name == "signin_record_disposition_guard" {
						guardCalls += trigger.Calls
					}
				}
				var exact bool
				if err := tx.QueryRow(ctx, `SELECT record IS NULL AND erased_cascade_id=$2 AND erased_generation=$3::text::numeric
 AND erased_contract_version=$4 AND erased_contract_fingerprint=$5 AND erased_retention_policy_version=$6::text::numeric
 FROM identity_password.signin_records WHERE proof_id=$1`, string(original), string(scope.CascadeID),
					strconv.FormatUint(scope.Generation, 10), selection.Contract.Version, selection.Contract.Fingerprint[:],
					strconv.FormatUint(selection.RetentionPolicyVersion, 10)).Scan(&exact); err != nil || !exact || guardCalls != 1 {
					t.Fatal("measured update did not perform the exact one-way native disposition", err)
				}
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT signin_record_plan_sample; RELEASE SAVEPOINT signin_record_plan_sample`); err != nil {
				t.Fatal("restore the retained target between bounded samples", err)
			}
			t.Logf("%s sample=%d candidate rows=%g; index=%s unique scanned rows=%g loops=%g removed=%g; shared hit=%d read=%d; server=%gms client=%s; rollback-only",
				test.name, sample+1, point.Rows, point.Index, point.Rows+point.Removed, point.Loops, point.Removed,
				plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, plans[0].ExecutionTime, elapsed)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back all plan-fixture inserts and probe erasures", err)
	}
	var retained bool
	if err := pool.Raw().QueryRow(ctx, `SELECT record IS NOT NULL AND num_nonnulls(erased_cascade_id,erased_generation,
 erased_contract_version,erased_contract_fingerprint,erased_retention_policy_version)=0
 FROM identity_password.signin_records WHERE proof_id=$1`, string(original)).Scan(&retained); err != nil || !retained {
		t.Fatal("rollback-only plan sampling changed the genuine original custody", err)
	}
	t.Log("New exact-key SQL has no predecessor timing baseline; warm owned-fixture samples include native SQL/guard work, not service acquisition, contention or production-scale qualification.")
}

type signinRecordPointPlan struct {
	Node        string  `json:"Node Type"`
	Relation    string  `json:"Relation Name"`
	Index       string  `json:"Index Name"`
	Condition   string  `json:"Index Cond"`
	Rows        float64 `json:"Actual Rows"`
	Loops       float64 `json:"Actual Loops"`
	Removed     float64 `json:"Rows Removed by Filter"`
	SharedHits  int     `json:"Shared Hit Blocks"`
	SharedReads int     `json:"Shared Read Blocks"`
	Plans       []signinRecordPointPlan
}

func (p *signinRecordPointPlan) relation(name string) *signinRecordPointPlan {
	if p.Relation == name && p.Node != "ModifyTable" {
		return p
	}
	for i := range p.Plans {
		if found := p.Plans[i].relation(name); found != nil {
			return found
		}
	}
	return nil
}

func (p *signinRecordPointPlan) signinKey() bool {
	if p.Node != "Index Scan" && p.Node != "Index Only Scan" {
		return false
	}
	if p.Index == "signin_records_pkey" {
		return strings.Contains(p.Condition, "proof_id")
	}
	if p.Index == "signin_records_user_anonymize_origins" {
		// The global command claim fixes tenant and purpose, and signin_records
		// uniquely references that exact tuple. Equality on tenant/user/command
		// through the partial page index still selects at most one original.
		return strings.Contains(p.Condition, "tenant_id") && strings.Contains(p.Condition, "user_id") && strings.Contains(p.Condition, "command_id =")
	}
	return p.Index == "signin_records_tenant_id_purpose_command_id_key" && strings.Contains(p.Condition, "tenant_id") &&
		strings.Contains(p.Condition, "purpose") && strings.Contains(p.Condition, "command_id")
}
