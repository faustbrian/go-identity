//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestNativeOTPUserAnonymizeErasure(t *testing.T) {
	testPublicSendPostgresScenarioWithOrigin(t, false, false, nil, &nativeOTPDeliveryOriginScenario{erasure: true})
}

// testNativeOTPAnonymizeErasure runs the identity/otp anonymization erasure on
// real challenges cloned from a committed native send: one live and one
// terminal challenge of the anonymized user, one live challenge of another
// user, and subject and destination lockouts.
func testNativeOTPAnonymizeErasure(t *testing.T, ctx context.Context, db *pgx.Conn, original identity.CommandID) {
	t.Helper()
	const tenant, user, other = "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", "AAAAAAAAAAAAAAAAAAAABA"
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, other); err != nil {
		t.Fatal(err)
	}
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 12}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The erasure step follows the consuming custody migration.
	var consuming bool
	if err := db.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure('otp_store.guard_original_custody()') IS NOT NULL`).Scan(&consuming); err != nil {
		t.Fatal(err)
	}
	if !consuming {
		custody, err := (ConsumingMigrationSource{Schema: "otp_store", Version: 104}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range custody {
			if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal("consuming custody migration", err)
			}
		}
	}
	erasure, err := (UserAnonymizeErasureMigrationSource{Schema: "otp_store", Version: 105}).Load(ctx)
	if err != nil || len(erasure) != 1 {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, erasure[0].UpSQL()); err != nil {
		t.Fatal("erasure migration", err)
	}
	if err := VerifyUserAnonymizeErasureSchema(ctx, db, "otp_store"); err != nil {
		t.Fatal("installed erasure guards not verified", err)
	}

	// Real challenge rows, cloned from the committed native send under fresh
	// commands so every foreign key and guard is the production one.
	clone := func(subject string, n byte, past bool) string {
		t.Helper()
		issue := otpCommand(t, ctx, db, tenant, n)
		id := "anonymize-" + hex.EncodeToString([]byte{n})
		at := "pg_catalog.clock_timestamp()"
		if past {
			at = "pg_catalog.clock_timestamp()-interval '10 minutes'"
		}
		if _, err := db.Exec(ctx, `INSERT INTO otp_store.challenges SELECT (pg_catalog.jsonb_populate_record(NULL::otp_store.challenges,
 pg_catalog.to_jsonb(c) || pg_catalog.jsonb_build_object('challenge_id',$1::text,'subject_id',$2::text,'issue_command_id','\x'||encode($3,'hex'),
 'scope_digest','\x'||encode(pg_catalog.sha256($3),'hex'),'state','issued','version',1,'used_attempts',0,'failed_attempts',0,'checks',0,
 'issued_at',`+at+`,'expires_at',`+at+`+interval '1 minute','terminal_at',NULL,'reserved_at',NULL,
 'consumer_command_id',NULL,'consumer_purpose',NULL,'consumer_fingerprint',NULL,'consumer_generation',NULL,'consumer_attempt_id',NULL,
 'consumer_attempt_fingerprint',NULL,'consumer_issuer_version',NULL,'consumer_envelope',NULL,'consumer_owner',NULL,
 'consumer_record_requirement',NULL,'consumer_subject_requirement',NULL,'anonymized_at',NULL))).*
 FROM otp_store.challenges c WHERE c.tenant_id=$4 ORDER BY c.issued_at LIMIT 1`, id, subject, issue, tenant); err != nil {
			t.Fatal("clone native challenge", err)
		}
		return id
	}
	live, terminal, foreign := clone(user, 91, false), clone(user, 92, true), clone(other, 93, false)
	// A reserved challenge carries sealed attempt custody, which holds the
	// destination; anonymization must revoke it and erase that custody.
	reserved := clone(user, 94, false)
	consumer := otpCommand(t, ctx, db, tenant, 95)
	if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET state='reserved',version=version+1,used_attempts=1,consumer_command_id=$2,consumer_purpose='identity.otp.send',
 consumer_fingerprint=pg_catalog.sha256($2),consumer_generation=1,consumer_attempt_id='AQEBAQEBAQEBAQEBAQEBAQ',consumer_attempt_fingerprint=pg_catalog.sha256('attempt'),
 consumer_issuer_version=1,reserved_at=pg_catalog.clock_timestamp(),consumer_envelope='\x01',consumer_owner='identity/otp',consumer_record_requirement=1,consumer_subject_requirement=0
 WHERE challenge_id=$1`, reserved, consumer); err != nil {
		t.Fatal("reserve a native challenge with sealed custody", err)
	}
	if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET state='expired',terminal_at=pg_catalog.clock_timestamp(),version=version+1 WHERE challenge_id=$1`, terminal); err != nil {
		t.Fatal(err)
	}
	key := [32]byte{77}
	profile, _ := newLockoutProfile(key)
	subject, otherSubject := profile.derive(tenant, "subject", "", user), profile.derive(tenant, "subject", "", other)
	destination := profile.derive(tenant, "destination", "sms", "+358401234567")
	for _, id := range []lockoutIdentity{subject, otherSubject, destination} {
		if _, err := db.Exec(ctx, `INSERT INTO otp_store.lockouts(tenant_id,kind,scope_digest) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, tenant, id.kind, id.digest[:]); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func(id string) string {
		t.Helper()
		var row string
		if err := db.QueryRow(ctx, `SELECT pg_catalog.to_jsonb(c)::text FROM otp_store.challenges c WHERE challenge_id=$1`, id).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	foreignBefore := snapshot(foreign)

	// Without a kernel-authorized ledger row, neither transition opens.
	for _, statement := range []string{
		`UPDATE otp_store.challenges SET version=version+1,send_family_digest=NULL,anonymized_at=pg_catalog.clock_timestamp(),code_digest=pg_catalog.sha256('x'),scope_digest=pg_catalog.sha256('y') WHERE challenge_id='` + terminal + `'`,
		`DELETE FROM otp_store.lockouts WHERE kind='subject'`,
	} {
		if _, err := db.Exec(ctx, statement); err == nil {
			t.Fatal("an unauthorized erasure transition was admitted", statement)
		}
	}
	// A forged ledger row without a pending cascade is refused.
	cascade, _ := identity.NewCascadeID()
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.user_anonymize_erasures(tenant_id,cascade_id,generation,subject_id,subject_lockout_digest) VALUES($1,$2,1,$3,$4)`, tenant, string(cascade), user, subject.digest[:]); err == nil {
		t.Fatal("a forged erasure ledger row was accepted")
	}

	// Admit the user's pending cascade with identity/otp in its manifest.
	admission, _ := identity.NewCommandID()
	commandKey, _ := base64.RawURLEncoding.Strict().DecodeString(string(admission))
	oldKey, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	// The kernel derives the trigger event from the admission command.
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(admission)))
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{19}}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{commandKey, oldKey}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{commandKey, oldKey}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, []any{tenant, user}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending' FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{tenant, user, string(cascade), commandKey, contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint) VALUES($1,$2,1,5,'identity/otp',1,$3)`, []any{tenant, string(cascade), contract.Fingerprint[:]}},
	} {
		if _, err := db.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("anonymize cascade fixture", err)
		}
	}
	// The ledger names only the cascade's own user.
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.user_anonymize_erasures(tenant_id,cascade_id,generation,subject_id,subject_lockout_digest) VALUES($1,$2,1,$3,$4)`, tenant, string(cascade), other, otherSubject.digest[:]); err == nil {
		t.Fatal("an erasure ledger row for another user was accepted")
	}

	pool, err := database.New(ctx, database.Config{DSN: os.Getenv("IDENTITY_OTP_POSTGRES_TEST_DSN"), Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = db.Config().Database; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{23})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAnonymizedOTPCompletion(pool, OTPAnonymizationCompletionConfiguration{Schema: "otp_store", MaximumDuration: 3 * time.Second, LockoutKey: key,
		ConsumerContract: contract, RetentionPolicyVersion: 1, CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: evidence}})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
	liveBefore, terminalBefore := snapshot(live), snapshot(terminal)
	held, err := completion.Complete(ctx, scope)
	if err != nil || held.State != OTPAnonymizationHeld || snapshot(live) != liveBefore || snapshot(terminal) != terminalBefore {
		t.Fatal("a held anonymization erased OTP custody", held.State, err)
	}
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
		t.Fatal(err)
	}
	done, err := completion.Complete(ctx, scope)
	if err != nil || done.State != OTPAnonymizationApplied || done.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("anonymization erasure did not apply", done.State, err)
	}
	var seen []string
	rows, err := db.Query(ctx, `SELECT challenge_id,state,anonymized_at IS NOT NULL,send_family_digest IS NULL FROM otp_store.challenges WHERE subject_id=$1 ORDER BY challenge_id`, user)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id, state string
		var anonymized, familyNull bool
		if err := rows.Scan(&id, &state, &anonymized, &familyNull); err != nil {
			t.Fatal(err)
		}
		if !anonymized || !familyNull || state == "issued" || state == "reserved" {
			t.Fatal("a challenge of the anonymized user kept live or attributable custody", id, state, anonymized, familyNull)
		}
		seen = append(seen, id+":"+state)
	}
	rows.Close()
	if len(seen) != 3 || snapshot(live) == liveBefore {
		t.Fatal("not every challenge of the anonymized user was erased", seen)
	}
	var liveState string
	if err := db.QueryRow(ctx, `SELECT state FROM otp_store.challenges WHERE challenge_id=$1`, live).Scan(&liveState); err != nil || liveState != "revoked" {
		t.Fatal("the live challenge was not revoked", liveState, err)
	}
	var reservedState string
	var custodyErased bool
	if err := db.QueryRow(ctx, `SELECT state,consumer_envelope IS NULL AND consumer_owner IS NULL AND consumer_record_requirement IS NULL AND consumer_subject_requirement IS NULL AND consumer_command_id IS NOT NULL
 FROM otp_store.challenges WHERE challenge_id=$1`, reserved).Scan(&reservedState, &custodyErased); err != nil || reservedState != "revoked" || !custodyErased {
		t.Fatal("the reserved challenge kept its sealed custody or was not revoked", reservedState, custodyErased, err)
	}
	var oldCode, newCode []byte
	if err := db.QueryRow(ctx, `SELECT code_digest FROM otp_store.challenges WHERE challenge_id=$1`, terminal).Scan(&newCode); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT decode(substr((pg_catalog.jsonb_extract_path_text($1::jsonb,'code_digest')),3),'hex')`, terminalBefore).Scan(&oldCode); err != nil || bytes.Equal(oldCode, newCode) {
		t.Fatal("the terminal challenge kept its code digest", err)
	}
	if snapshot(foreign) != foreignBefore {
		t.Fatal("another user's challenge changed")
	}
	var kinds []string
	lockouts, err := db.Query(ctx, `SELECT kind||':'||encode(scope_digest,'hex') FROM otp_store.lockouts WHERE tenant_id=$1 ORDER BY 1`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	for lockouts.Next() {
		var k string
		if err := lockouts.Scan(&k); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, k)
	}
	lockouts.Close()
	for _, k := range kinds {
		if k == "subject:"+hex.EncodeToString(subject.digest[:]) {
			t.Fatal("the anonymized user's subject lockout survived")
		}
	}
	if !contains(kinds, "subject:"+hex.EncodeToString(otherSubject.digest[:])) || !contains(kinds, "destination:"+hex.EncodeToString(destination.digest[:])) {
		t.Fatal("a non-subject or another subject's lockout was erased", kinds)
	}
	// A ledger row cannot unlock a different subject's or a destination lockout.
	for _, statement := range []string{
		`DELETE FROM otp_store.lockouts WHERE kind='subject' AND scope_digest='\x` + hex.EncodeToString(otherSubject.digest[:]) + `'`,
		`DELETE FROM otp_store.lockouts WHERE kind='destination'`,
		`UPDATE otp_store.challenges SET version=version+1 WHERE challenge_id='` + terminal + `'`,
		`UPDATE otp_store.user_anonymize_erasures SET subject_id='` + other + `'`,
		`DELETE FROM otp_store.user_anonymize_erasures`,
	} {
		if _, err := db.Exec(ctx, statement); err == nil {
			t.Fatal("a guarded erasure state changed", statement)
		}
	}
	again, err := completion.Complete(ctx, scope)
	if err != nil || again.State != OTPAnonymizationApplied || !bytes.Equal(mustMarshal(t, again.Acknowledgement), mustMarshal(t, done.Acknowledgement)) {
		t.Fatal("a repeated completion was not idempotent", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := completion.ReadUserAnonymizeOTPCompletion(ctx, tx, scope)
	_ = tx.Rollback(ctx)
	if err != nil || !bytes.Equal(mustMarshal(t, read), mustMarshal(t, done.Acknowledgement)) {
		t.Fatal("the completion source did not authenticate the recorded acknowledgement", err)
	}
	// Restoring an original guard must fail readiness.
	base, err := guardBody(challengeSchemaSQL, "guard_challenge")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `CREATE OR REPLACE FUNCTION otp_store.guard_challenge() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$`+base+`$guard$`); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUserAnonymizeErasureSchema(ctx, db, "otp_store"); err == nil {
		t.Fatal("readiness accepted a restored original guard")
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func mustMarshal(t *testing.T, ack identity.LifecycleAcknowledgementV1) []byte {
	t.Helper()
	wire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
