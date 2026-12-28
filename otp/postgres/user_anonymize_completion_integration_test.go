//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	if err != nil || len(erasure) != 2 {
		t.Fatal(err)
	}
	for _, m := range erasure {
		if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal("erasure migration", m.Version(), err)
		}
	}
	// Delivery origins are installed, so the erasure must also reach the
	// subject-less challenges they link: readiness waits for that step.
	if err := VerifyUserAnonymizeErasureSchema(ctx, db, "otp_store"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("readiness accepted origins without the origin erasure", err)
	}
	installOTPAnonymizeOriginErasure(t, ctx, db)
	if err := VerifyUserAnonymizeErasureSchema(ctx, db, "otp_store"); err != nil {
		t.Fatal("installed erasure guards not verified", err)
	}
	var anonymousOriginal string
	if err := db.QueryRow(ctx, `SELECT o.challenge_id FROM otp_store.user_anonymize_delivery_origins o JOIN otp_store.challenges c USING(tenant_id,challenge_id)
 WHERE o.tenant_id=$1 AND o.user_id=$2 AND c.subject_id=''`, tenant, user).Scan(&anonymousOriginal); err != nil {
		t.Fatal("the native anonymous send recorded no origin for its recipient", err)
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
 FROM otp_store.challenges c WHERE c.tenant_id=$4 AND c.send_family_digest IS NOT NULL ORDER BY c.issued_at LIMIT 1`, id, subject, issue, tenant); err != nil {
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

	contract := otpAnonymizeTestContract
	admit := func(subjectUser string, cascade identity.CascadeID) {
		t.Helper()
		admitOTPAnonymizeCascade(t, ctx, db, tenant, subjectUser, cascade, original)
	}
	admit(user, cascade)
	// The ledger names only the cascade's own user.
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.user_anonymize_erasures(tenant_id,cascade_id,generation,subject_id,subject_lockout_digest) VALUES($1,$2,1,$3,$4)`, tenant, string(cascade), other, otherSubject.digest[:]); err == nil {
		t.Fatal("an erasure ledger row for another user was accepted")
	}

	pool, err := database.New(ctx, database.Config{DSN: os.Getenv("IDENTITY_OTP_POSTGRES_TEST_DSN"), Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = db.Config().Database; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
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
	// While the reservation's consuming command is pending, live lease or
	// not, nothing is erased; once its journal is terminal, completion proceeds.
	reservedBefore := snapshot(reserved)
	if _, err := db.Exec(ctx, `WITH instant AS MATERIALIZED(SELECT pg_catalog.clock_timestamp() AS now) UPDATE identity.commands SET state='pending',generation=1,attempt=1,
 lease_owner=$1,lease_until=instant.now+interval '1 minute',heartbeat_at=instant.now,created_at=instant.now,updated_at=instant.now FROM instant WHERE command_id=$1`, consumer); err != nil {
		t.Fatal("lease the consuming command", err)
	}
	leased, err := completion.Complete(ctx, scope)
	if err != nil || leased.State != OTPAnonymizationRemaining || snapshot(reserved) != reservedBefore || snapshot(live) != liveBefore {
		t.Fatal("anonymization erased custody under a live consuming lease", leased.State, err)
	}
	if _, err := db.Exec(ctx, `UPDATE identity.commands SET lease_until=pg_catalog.clock_timestamp()-interval '1 second' WHERE command_id=$1`, consumer); err != nil {
		t.Fatal(err)
	}
	expired, err := completion.Complete(ctx, scope)
	if err != nil || expired.State != OTPAnonymizationRemaining || snapshot(reserved) != reservedBefore {
		t.Fatal("anonymization erased custody of a pending consuming command after its lease", expired.State, err)
	}
	consumerID := identity.CommandID(base64.RawURLEncoding.EncodeToString(consumer))
	pending := func() ([]UserAnonymizePendingConsumer, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return completion.ReadUserAnonymizePendingConsumers(ctx, tx, scope, 16)
	}
	// This fixture's consumer claim carries no real scope, so the kernel's
	// reader refuses it: routing fails closed, never as a schema-less route.
	var unroutable UserAnonymizeOTPConsumerClaimError
	if refused, err := pending(); !errors.As(err, &unroutable) || unroutable.CommandID != consumerID || !errors.As(err, new(identity.ForbiddenError)) || refused != nil {
		t.Fatal("a pending consumer whose claim names no operation was not reported by name", refused, err)
	}
	// The claimed operation (read from the claim in production, proven in
	// the kernel row) supplies the schema the challenge row does not keep.
	claimed := identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-consumer", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequirement(1), SubjectRequirement: identity.FeatureSubjectRequirement(0)}
	completion.operationOf = func(_ context.Context, _ pgx.Tx, command identity.CommandID) (identity.FeatureOperation, error) {
		if command != consumerID {
			return identity.FeatureOperation{}, identity.ForbiddenError{}
		}
		return claimed, nil
	}
	pendingConsumers, err := pending()
	if err != nil || len(pendingConsumers) != 1 || pendingConsumers[0] != (UserAnonymizePendingConsumer{CommandID: consumerID, Route: UserAnonymizeOTPConsumerRoute{Owner: "identity/otp", OperationID: "identity.otp.send", Schema: "identity-otp-send-consumer", SchemaVersion: 1, Record: 1, Subject: 0}}) {
		t.Fatal("the pending consumer list did not name the reservation's command and claimed schema", pendingConsumers, err)
	}
	// A claim that disagrees with what the reserved challenge retains is
	// never routed.
	claimed.Owner = "identity/mfa"
	if mismatched, err := pending(); !errors.As(err, &unroutable) || unroutable.CommandID != consumerID || mismatched != nil {
		t.Fatal("a pending consumer whose claim disagrees with its challenge was not reported by name", mismatched, err)
	}
	claimed.Owner = "identity/otp"
	// The kernel recovery settles it (proven in the native consuming test);
	// here the journal is simply ended so erasure can be observed.
	if _, err := db.Exec(ctx, `WITH instant AS MATERIALIZED(SELECT pg_catalog.clock_timestamp() AS now) UPDATE identity.commands SET state='aborted',updated_at=instant.now,result_version=1,terminal_class='denied',result=$1,terminal_at=instant.now FROM instant WHERE command_id=$1`, consumer); err != nil {
		t.Fatal("end the consuming journal", err)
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
	// The native anonymous send's challenge has no subject; its origin links
	// it to the user, so it is erased too and the origin no longer names them.
	var originalState string
	var originalAnonymized bool
	var userOrigins int
	if err := db.QueryRow(ctx, `SELECT state,anonymized_at IS NOT NULL AND send_family_digest IS NULL,(SELECT count(*) FROM otp_store.user_anonymize_delivery_origins WHERE tenant_id=$1 AND user_id=$2)
 FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$3`, tenant, user, anonymousOriginal).Scan(&originalState, &originalAnonymized, &userOrigins); err != nil ||
		originalState != "revoked" || !originalAnonymized || userOrigins != 0 {
		t.Fatal("the user's anonymous-send challenge or its origin survived the erasure", originalState, originalAnonymized, userOrigins, err)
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
	// A hold placed after the acknowledgement does not hide it. The native
	// hold writer advances the privacy epoch on placement.
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
		t.Fatal(err)
	}
	afterHold, err := completion.Complete(ctx, scope)
	if err != nil || afterHold.State != OTPAnonymizationApplied || !bytes.Equal(mustMarshal(t, afterHold.Acknowledgement), mustMarshal(t, done.Acknowledgement)) {
		t.Fatal("a later hold hid the recorded acknowledgement", afterHold.State, err)
	}
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
		t.Fatal(err)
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
	// A user with no OTP rows acknowledges not-applicable, never silence.
	const empty = "AAAAAAAAAAAAAAAAAAAABQ"
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, empty); err != nil {
		t.Fatal(err)
	}
	emptyCascade, _ := identity.NewCascadeID()
	admit(empty, emptyCascade)
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, empty); err != nil {
		t.Fatal(err)
	}
	none, err := completion.Complete(ctx, kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: empty, CascadeID: emptyCascade, Generation: 1})
	if err != nil || none.State != OTPAnonymizationApplied || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("a user without OTP rows was not acknowledged not-applicable", none.State, err)
	}
	// Race: a reservation in flight across the gate is waited for and seen.
	const racer = "AAAAAAAAAAAAAAAAAAAABg"
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, racer); err != nil {
		t.Fatal(err)
	}
	raced := clone(racer, 96, false)
	raceConsumer := otpCommand(t, ctx, db, tenant, 97)
	raceCascade, _ := identity.NewCascadeID()
	admit(racer, raceCascade)
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, racer); err != nil {
		t.Fatal(err)
	}
	reservation, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reservation.Rollback(context.Background()) }()
	if _, err := reservation.Exec(ctx, `WITH instant AS MATERIALIZED(SELECT pg_catalog.clock_timestamp() AS now) UPDATE identity.commands SET state='pending',generation=1,attempt=1,
 lease_owner=$1,lease_until=instant.now+interval '1 minute',heartbeat_at=instant.now,created_at=instant.now,updated_at=instant.now FROM instant WHERE command_id=$1`, raceConsumer); err != nil {
		t.Fatal(err)
	}
	if _, err := reservation.Exec(ctx, `UPDATE otp_store.challenges SET state='reserved',version=version+1,used_attempts=1,consumer_command_id=$2,consumer_purpose='identity.otp.send',
 consumer_fingerprint=pg_catalog.sha256($2),consumer_generation=1,consumer_attempt_id='AQEBAQEBAQEBAQEBAQEBAQ',consumer_attempt_fingerprint=pg_catalog.sha256('attempt'),
 consumer_issuer_version=1,reserved_at=pg_catalog.clock_timestamp(),consumer_envelope='\x01',consumer_owner='identity/otp',consumer_record_requirement=1,consumer_subject_requirement=0
 WHERE challenge_id=$1`, raced, raceConsumer); err != nil {
		t.Fatal(err)
	}
	type raceResult struct {
		out OTPAnonymizationCompletionResult
		err error
	}
	finished := make(chan raceResult, 1)
	raceScope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: racer, CascadeID: raceCascade, Generation: 1}
	go func() {
		out, err := completion.Complete(ctx, raceScope)
		finished <- raceResult{out, err}
	}()
	select {
	case r := <-finished:
		t.Fatal("completion passed the gate while a reservation held the challenge", r.out.State, r.err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := reservation.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-finished
	var raceState string
	var raceCustody bool
	if err := db.QueryRow(ctx, `SELECT state,consumer_envelope IS NOT NULL AND anonymized_at IS NULL FROM otp_store.challenges WHERE challenge_id=$1`, raced).Scan(&raceState, &raceCustody); err != nil {
		t.Fatal(err)
	}
	if r.err != nil || r.out.State != OTPAnonymizationRemaining || raceState != "reserved" || !raceCustody {
		t.Fatal("a reservation committed across the gate lost its custody", r.out.State, raceState, raceCustody, r.err)
	}
	// One ledger row deletes at most one subject lockout.
	if _, err := db.Exec(ctx, `INSERT INTO otp_store.lockouts(tenant_id,kind,scope_digest) VALUES($1,'subject',$2)`, tenant, subject.digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `DELETE FROM otp_store.lockouts WHERE kind='subject' AND scope_digest=$1`, subject.digest[:]); err == nil {
		t.Fatal("one ledger row deleted a second subject lockout")
	}
	proveOriginLinkedOTPAnonymizeErasure(t, ctx, db, pool, completion, clone, admit, snapshot, other)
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

var otpAnonymizeTestContract = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{19}}

// admitOTPAnonymizeCascade supplies a trusted pending user-anonymization
// admission, held, with identity/otp in its manifest, cloning the claim and
// committed journal of an existing command. It does not exercise initiation.
func admitOTPAnonymizeCascade(t *testing.T, ctx context.Context, db *pgx.Conn, tenant, subjectUser string, cascade identity.CascadeID, cloneFrom identity.CommandID) {
	t.Helper()
	oldKey, _ := base64.RawURLEncoding.Strict().DecodeString(string(cloneFrom))
	admission, _ := identity.NewCommandID()
	commandKey, _ := base64.RawURLEncoding.Strict().DecodeString(string(admission))
	// The kernel derives the trigger event from the admission command.
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(admission)))
	contract := otpAnonymizeTestContract
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{commandKey, oldKey}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{commandKey, oldKey}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, []any{tenant, subjectUser}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending' FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{tenant, subjectUser, string(cascade), commandKey, contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint) VALUES($1,$2,1,5,'identity/otp',1,$3)`, []any{tenant, string(cascade), contract.Fingerprint[:]}},
	} {
		if _, err := db.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("anonymize cascade fixture", err)
		}
	}
}

// installOTPAnonymizeErasure installs the kernel cascade history and every
// otp prerequisite of the erasure step that a harness has not installed.
func installOTPAnonymizeErasure(t *testing.T, ctx context.Context, db *pgx.Conn) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 12}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("kernel cascade history", migration.Version(), err)
			}
		}
	}
	present := func(object string) bool {
		var ok bool
		if err := db.QueryRow(ctx, `SELECT pg_catalog.to_regprocedure($1) IS NOT NULL`, object).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	install := func(source interface {
		Load(context.Context) ([]migrations.Migration, error)
	}) {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range steps {
			if _, err := db.Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal("otp prerequisite", m.Version(), err)
			}
		}
	}
	if !present("otp_store.guard_send_family()") {
		install(SendFamilyMigrationSource{Schema: "otp_store", Version: 110})
	}
	if !present("otp_store.guard_issuance_family()") {
		install(IssuanceMigrationSource{Schema: "otp_store", Version: 111})
	}
	if !present("otp_store.guard_original_custody()") {
		install(ConsumingMigrationSource{Schema: "otp_store", Version: 112})
	}
	install(UserAnonymizeErasureMigrationSource{Schema: "otp_store", Version: 120})
	if err := VerifyUserAnonymizeErasureSchema(ctx, db, "otp_store"); err != nil {
		t.Fatal("installed erasure schema not verified", err)
	}
}

// installOTPAnonymizeOriginErasure installs the origin erasure step and
// proves its install check refuses any guard it does not expect.
func installOTPAnonymizeOriginErasure(t *testing.T, ctx context.Context, db *pgx.Conn) {
	t.Helper()
	steps, err := (UserAnonymizeOriginErasureMigrationSource{Schema: "otp_store", Version: 121}).Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal(err)
	}
	expected, err := userAnonymizeOriginErasureGuards()
	if err != nil {
		t.Fatal(err)
	}
	refused := func(why, body string, guard string) {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `CREATE OR REPLACE FUNCTION otp_store.`+guard+`() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$`+strings.ReplaceAll(body, "@schema@", `"otp_store"`)+`$guard$`); err != nil {
			t.Fatal(err)
		}
		var pg *pgconn.PgError
		if _, err := tx.Exec(ctx, steps[0].UpSQL()); !errors.As(err, &pg) || pg.Code != "55000" {
			t.Fatal("the origin erasure installed over "+why, err)
		}
	}
	refused("an altered challenge guard", expected.challenge+"\n", "guard_challenge")
	refused("an altered origin guard", expected.origin+"\n", "guard_delivery_origin")
	if _, err := db.Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("origin erasure migration", err)
	}
	var pg *pgconn.PgError
	if _, err := db.Exec(ctx, steps[0].UpSQL()); !errors.As(err, &pg) || pg.Code != "55000" {
		t.Fatal("the origin erasure re-ran over its own guards", err)
	}
}

// proveOriginLinkedOTPAnonymizeErasure erases a user whose only OTP custody
// is subject-less challenges a delivery origin links to them: a live one and
// one reserved by a pending consuming command. Completion waits for that
// command, routes it, lets the owner hook confirm it for this user only, then
// revokes and anonymizes both challenges and deletes the user's origins,
// leaving another user's origin-linked challenge untouched. The guards admit
// only those transitions.
func proveOriginLinkedOTPAnonymizeErasure(t *testing.T, ctx context.Context, db *pgx.Conn, pool *database.Pool, completion *AnonymizedOTPCompletion,
	clone func(string, byte, bool) string, admit func(string, identity.CascadeID), snapshot func(string) string, other string) {
	t.Helper()
	const tenant, linked = "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAABw"
	if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, linked); err != nil {
		t.Fatal(err)
	}
	origin := func(challenge, user string) {
		t.Helper()
		if _, err := db.Exec(ctx, `INSERT INTO otp_store.user_anonymize_delivery_origins(tenant_id,user_id,command_id,command_purpose,command_fingerprint,command_generation,challenge_id,effect_id,effect_index)
 SELECT c.tenant_id,$2,c.issue_command_id,c.issue_command_purpose,c.issue_fingerprint,1,c.challenge_id,encode(pg_catalog.sha256(pg_catalog.convert_to(c.challenge_id,'UTF8')),'hex'),0
 FROM otp_store.challenges c WHERE c.tenant_id=$1 AND c.challenge_id=$3`, tenant, user, challenge); err != nil {
			t.Fatal("origin fixture", err)
		}
	}
	live, reserved, foreign := clone("", 98, false), clone("", 99, false), clone("", 101, false)
	origin(live, linked)
	origin(reserved, linked)
	origin(foreign, other)
	consumer := otpCommand(t, ctx, db, tenant, 100)
	if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET state='reserved',version=version+1,used_attempts=1,consumer_command_id=$2,consumer_purpose='identity.otp.send',
 consumer_fingerprint=pg_catalog.sha256($2),consumer_generation=1,consumer_attempt_id='AQEBAQEBAQEBAQEBAQEBAQ',consumer_attempt_fingerprint=pg_catalog.sha256('attempt'),
 consumer_issuer_version=1,reserved_at=pg_catalog.clock_timestamp(),consumer_envelope='\x01',consumer_owner='identity/otp',consumer_record_requirement=1,consumer_subject_requirement=1
 WHERE challenge_id=$1`, reserved, consumer); err != nil {
		t.Fatal("reserve the origin-linked challenge", err)
	}
	if _, err := db.Exec(ctx, `WITH instant AS MATERIALIZED(SELECT pg_catalog.clock_timestamp() AS now) UPDATE identity.commands SET state='pending',generation=1,attempt=1,
 lease_owner=$1,lease_until=instant.now-interval '1 second',heartbeat_at=instant.now,created_at=instant.now,updated_at=instant.now FROM instant WHERE command_id=$1`, consumer); err != nil {
		t.Fatal("leave the consuming command pending", err)
	}
	// Without the user in the erasure ledger no origin may be deleted.
	if _, err := db.Exec(ctx, `DELETE FROM otp_store.user_anonymize_delivery_origins WHERE user_id=$1`, linked); err == nil {
		t.Fatal("an origin of a user outside the erasure ledger was deleted")
	}
	cascade, _ := identity.NewCascadeID()
	admit(linked, cascade)
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, linked); err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: linked, CascadeID: cascade, Generation: 1}
	liveBefore, reservedBefore, foreignBefore := snapshot(live), snapshot(reserved), snapshot(foreign)
	waiting, err := completion.Complete(ctx, scope)
	if err != nil || waiting.State != OTPAnonymizationRemaining || snapshot(live) != liveBefore || snapshot(reserved) != reservedBefore {
		t.Fatal("anonymization erased an origin-linked challenge under a pending consuming command", waiting.State, err)
	}
	consumerID := identity.CommandID(base64.RawURLEncoding.EncodeToString(consumer))
	claimed := identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-signin-anonymous", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequirement(1), SubjectRequirement: identity.FeatureSubjectRequirement(1)}
	completion.operationOf = func(_ context.Context, _ pgx.Tx, command identity.CommandID) (identity.FeatureOperation, error) {
		if command != consumerID {
			return identity.FeatureOperation{}, identity.ForbiddenError{}
		}
		return claimed, nil
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := completion.ReadUserAnonymizePendingConsumers(ctx, tx, scope, 16)
	if err != nil || len(listed) != 1 || listed[0] != (UserAnonymizePendingConsumer{CommandID: consumerID, Route: UserAnonymizeOTPConsumerRoute{Owner: "identity/otp", OperationID: "identity.otp.send", Schema: "identity-otp-signin-anonymous", SchemaVersion: 1, Record: 1, Subject: 1}}) {
		_ = tx.Rollback(ctx)
		t.Fatal("the origin-linked pending consumer was not routed", listed, err)
	}
	// The kernel recovery's owner hook confirms the challenge for this user,
	// and for no one else.
	confirmed, err := completion.LockUserAnonymizeOTPConsumer(ctx, tx, scope, consumerID)
	_ = tx.Rollback(ctx)
	if err != nil || confirmed != reserved {
		t.Fatal("the owner hook did not confirm the origin-linked reservation", confirmed, err)
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = completion.LockUserAnonymizeOTPConsumer(ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: identity.UserID(other), CascadeID: cascade, Generation: 1}, consumerID)
	_ = tx.Rollback(ctx)
	if !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the owner hook confirmed another user's origin-linked reservation", err)
	}
	if _, err := db.Exec(ctx, `WITH instant AS MATERIALIZED(SELECT pg_catalog.clock_timestamp() AS now) UPDATE identity.commands SET state='aborted',updated_at=instant.now,result_version=1,terminal_class='denied',result=$1,terminal_at=instant.now FROM instant WHERE command_id=$1`, consumer); err != nil {
		t.Fatal("end the consuming journal", err)
	}
	done, err := completion.Complete(ctx, scope)
	if err != nil || done.State != OTPAnonymizationApplied || done.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("origin-linked anonymization did not apply", done.State, err)
	}
	for _, id := range []string{live, reserved} {
		var state string
		var erased bool
		if err := db.QueryRow(ctx, `SELECT state,anonymized_at IS NOT NULL AND send_family_digest IS NULL AND consumer_envelope IS NULL AND consumer_owner IS NULL FROM otp_store.challenges WHERE challenge_id=$1`, id).Scan(&state, &erased); err != nil || state != "revoked" || !erased {
			t.Fatal("an origin-linked challenge kept live or attributable custody", id, state, erased, err)
		}
	}
	var origins, foreignOrigins int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.user_anonymize_delivery_origins WHERE user_id=$1),(SELECT count(*) FROM otp_store.user_anonymize_delivery_origins WHERE user_id=$2 AND challenge_id=$3)`, linked, other, foreign).Scan(&origins, &foreignOrigins); err != nil || origins != 0 || foreignOrigins != 1 {
		t.Fatal("the erased user's origins survived, or another user's was deleted", origins, foreignOrigins, err)
	}
	if snapshot(foreign) != foreignBefore {
		t.Fatal("another user's origin-linked challenge changed")
	}
	// A later origin of the erased user is deletable only once its challenge
	// is anonymized; nothing else about an origin can change.
	fresh := clone("", 102, false)
	origin(fresh, linked)
	// An origin never reaches a challenge with a subject of its own: another
	// user's challenge stays out of the erased user's anonymization.
	owned := clone(other, 103, false)
	origin(owned, linked)
	if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET state='revoked',terminal_at=pg_catalog.clock_timestamp(),version=version+1 WHERE challenge_id=$1`, owned); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE otp_store.challenges SET state='revoked',terminal_at=pg_catalog.clock_timestamp(),version=version+1 WHERE challenge_id=$1`, foreign); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`DELETE FROM otp_store.user_anonymize_delivery_origins WHERE challenge_id='` + fresh + `'`,
		`DELETE FROM otp_store.user_anonymize_delivery_origins WHERE challenge_id='` + foreign + `'`,
		`UPDATE otp_store.user_anonymize_delivery_origins SET user_id='` + linked + `' WHERE challenge_id='` + foreign + `'`,
		`TRUNCATE otp_store.user_anonymize_delivery_origins`,
		`UPDATE otp_store.challenges SET version=version+1,send_family_digest=NULL,anonymized_at=pg_catalog.clock_timestamp(),code_digest=pg_catalog.sha256('x'),scope_digest=pg_catalog.sha256('y') WHERE challenge_id='` + owned + `'`,
		`UPDATE otp_store.challenges SET version=version+1,send_family_digest=NULL,anonymized_at=pg_catalog.clock_timestamp(),code_digest=pg_catalog.sha256('x'),scope_digest=pg_catalog.sha256('y') WHERE challenge_id='` + foreign + `'`,
	} {
		if _, err := db.Exec(ctx, statement); err == nil {
			t.Fatal("a guarded origin erasure state changed", statement)
		}
	}
}

// proveNativeAnonymizedConsuming runs the identity/otp anonymization against a
// genuine native consuming reservation of the user: the kernel's trusted
// recovery refuses a live lease and another user, settles an expired lease
// through the contributor's own rollback and is repeat-safe; erasure then
// applies; and a replay of the original command returns its stored terminal
// receipt, never a fresh effect or an unknown outcome.
func proveNativeAnonymizedConsuming(t *testing.T, ctx context.Context, db *pgx.Conn, pool *database.Pool, mode string, coordinator *kernel.Coordinator,
	spec identity.FeatureCommandSpec, command identity.Command, plan kernel.CommandPlan, reservation kernel.Reservation, issue []byte) {
	t.Helper()
	const tenant, user = "tenant", "user"
	if mode == "native-credential-anonymized-consume" {
		work, err := coordinator.Begin(ctx, reservation)
		if err != nil {
			t.Fatal("native protected begin", err)
		}
		result, err := coordinator.ApplyFeature(ctx, work, command)
		if err != nil {
			coordinator.Abort(work, identity.UnavailableError{})
			t.Fatal("native protected apply", err)
		}
		if _, err = coordinator.Commit(work, result); err != nil {
			t.Fatal("native protected commit", err)
		}
	}
	installOTPAnonymizeErasure(t, ctx, db)
	cascade, _ := identity.NewCascadeID()
	admitOTPAnonymizeCascade(t, ctx, db, tenant, user, cascade, identity.CommandID(base64.RawURLEncoding.EncodeToString(issue)))
	if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
		t.Fatal(err)
	}
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{23})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAnonymizedOTPCompletion(pool, OTPAnonymizationCompletionConfiguration{Schema: "otp_store", MaximumDuration: 3 * time.Second, LockoutKey: [32]byte{0x61},
		ConsumerContract: otpAnonymizeTestContract, RetentionPolicyVersion: 1, CurrentKeyVersion: 1, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{1: evidence}})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/otp", Contract: otpAnonymizeTestContract, RetentionPolicyVersion: 1}
	original := spec.Binding.CommandID
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original))
	recoverOnce := func(target kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizeOTPConsumerRecoveryResult, error) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := pool.Raw().Begin(call)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		out, err := coordinator.RecoverUserAnonymizeOTPConsumer(call, tx, target, original, selection, completion)
		if err == nil {
			if commitErr := tx.Commit(call); commitErr != nil {
				t.Fatal(commitErr)
			}
		}
		return out, err
	}
	state := func() (string, string) {
		t.Helper()
		var challenge, journal string
		if err := db.QueryRow(ctx, `SELECT (SELECT state FROM otp_store.challenges WHERE consumer_command_id=$1),(SELECT state FROM identity.commands WHERE command_id=$1)`, key).Scan(&challenge, &journal); err != nil {
			t.Fatal(err)
		}
		return challenge, journal
	}
	switch mode {
	case "native-credential-anonymized-consume":
		applied, err := completion.Complete(ctx, scope)
		if err != nil || applied.State != OTPAnonymizationApplied {
			t.Fatal("anonymization after a committed consume did not apply", applied.State, err)
		}
		var anonymized, custodyErased bool
		if err := db.QueryRow(ctx, `SELECT anonymized_at IS NOT NULL,consumer_envelope IS NULL FROM otp_store.challenges WHERE consumer_command_id=$1`, key).Scan(&anonymized, &custodyErased); err != nil || !anonymized || !custodyErased {
			t.Fatal("the consumed challenge kept attributable custody", anonymized, custodyErased, err)
		}
		// Row (a): the original replay is the stored committed receipt.
		for range 2 {
			_, replay, err := coordinator.ReserveOTPCommand(ctx, spec.Binding, command, plan)
			if err != nil || replay.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("replay after anonymization was not the stored terminal receipt", replay.Outcome, err)
			}
		}
		var domains int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM public.native_otp_domain`).Scan(&domains); err != nil || domains != 1 {
			t.Fatal("replay after anonymization repeated the effect", domains, err)
		}
	default:
		// The reservation is pending: completion leaves it untouched.
		remaining, err := completion.Complete(ctx, scope)
		if err != nil || remaining.State != OTPAnonymizationRemaining {
			t.Fatal("anonymization did not wait for the pending consuming command", remaining.State, err)
		}
		// A live lease is refused without change.
		live, err := recoverOnce(scope)
		if challenge, journal := state(); err != nil || live.Receipt.Outcome != identity.CommitOutcomeInProgress || challenge != "reserved" || journal != "pending" {
			t.Fatal("trusted recovery acted on a live lease", live.Receipt.Outcome, challenge, journal, err)
		}
		// Another user's admission cannot settle this user's command.
		if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES('tenant','stranger','active',1,1,1,1)`); err != nil {
			t.Fatal(err)
		}
		strangerCascade, _ := identity.NewCascadeID()
		admitOTPAnonymizeCascade(t, ctx, db, tenant, "stranger", strangerCascade, identity.CommandID(base64.RawURLEncoding.EncodeToString(issue)))
		if _, err := db.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant' AND user_id='stranger'`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(ctx, `UPDATE identity.commands SET lease_until=pg_catalog.clock_timestamp()-interval '1 second' WHERE command_id=$1`, key); err != nil {
			t.Fatal(err)
		}
		if _, err := recoverOnce(kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: "stranger", CascadeID: strangerCascade, Generation: 1}); err == nil {
			t.Fatal("another user's admission settled this user's consuming command")
		}
		if challenge, journal := state(); challenge != "reserved" || journal != "pending" {
			t.Fatal("a refused recovery changed the reservation", challenge, journal)
		}
		// Row (b): the expired lease settles through the contributor's rollback.
		settled, err := recoverOnce(scope)
		if challenge, journal := state(); err != nil || settled.Receipt.Outcome != identity.CommitOutcomeNotCommitted || challenge != "released" || journal != "aborted" {
			t.Fatal("trusted recovery did not roll the fenced reservation back", settled.Receipt.Outcome, challenge, journal, err)
		}
		again, err := recoverOnce(scope)
		if challenge, journal := state(); err != nil || again.Receipt.Outcome != identity.CommitOutcomeNotCommitted || challenge != "released" || journal != "aborted" {
			t.Fatal("a repeated trusted recovery did not return the settled receipt", again.Receipt.Outcome, challenge, journal, err)
		}
		applied, err := completion.Complete(ctx, scope)
		if err != nil || applied.State != OTPAnonymizationApplied {
			t.Fatal("anonymization did not apply after settlement", applied.State, err)
		}
		// Same-key takeover after anonymization: a defined terminal answer.
		for range 2 {
			_, replay, err := coordinator.ReserveOTPCommand(ctx, spec.Binding, command, plan)
			if replay.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("same-key takeover after anonymization was not the stored rollback", replay.Outcome, err)
			}
			var unknown identity.UnknownCommitError
			if errors.As(err, &unknown) {
				t.Fatal("same-key takeover answered an unknown outcome")
			}
		}
	}
}
