//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

var riskAnonymizeContract = identitypostgres.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{43}}

// riskAnonymizeFixture installs the kernel anonymization cascade, the risk
// issued and CAPTCHA evidence schema and the risk checkpoint in a task-owned
// database.
func riskAnonymizeFixture(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	c, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || c.Host != "127.0.0.1" || c.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.ConnectConfig(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "risk_anonymize_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	// ConnString keeps the parsed DSN's database, so address the owned one
	// through the URL itself.
	owned, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	owned.Path = "/" + name
	pool, err := database.Connect(ctx, database.Config{DSN: owned.String(), MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = pool.Shutdown(cleanup)
		vetRiskDatabase(t, name)
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned database cleanup", err)
		}
		_ = admin.Close(cleanup)
	})
	base := identitypostgres.StatusMigrationSource{Base: identitypostgres.MigrationSource{}, Version: 10}
	privacy := identitypostgres.PrivacyExportMigrationSource{Base: base, Version: 40}
	fence := identitypostgres.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 41, ValidationVersion: 42}
	kernel, err := (identitypostgres.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 43}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, m := range kernel {
		steps = append(steps, m.UpSQL())
	}
	risk, err := (MigrationSource{Schema: "risk_store", Version: 20}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	captcha, err := (CaptchaMigrationSource{Schema: "risk_store", Version: 40}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := (UserAnonymizeMigrationSource{Schema: "risk_store", Version: 50}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range append(append(risk, captcha...), checkpoint...) {
		steps = append(steps, m.UpSQL())
	}
	for _, sql := range steps {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install risk anonymization history", err)
		}
	}
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1),('tenant-a','neighbor','active',1),('tenant-a','empty-user','active',1)`)
	return ctx, pool
}

func riskAnonymizeExec(t *testing.T, ctx context.Context, pool *database.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
		t.Fatal(sql, err)
	}
}

// seedRiskEvidence stores one issued evidence row and returns its command.
// lifetime is how long from now the evidence stays live; a negative lifetime
// stores already expired evidence.
func seedRiskEvidence(t *testing.T, ctx context.Context, pool *database.Pool, user string, seed byte, lifetime time.Duration) {
	t.Helper()
	command := bytes.Repeat([]byte{seed}, 16)
	digest := bytes.Repeat([]byte{seed}, 32)
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.risk.evaluate',$2,1,$3)`, command, digest, []byte{1})
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.risk.evaluate')`, command)
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO risk_store.issued_evidence(tenant_id,command_id,command_purpose,record_id,user_id,purpose,policy_version,key_version,binding_digest,intent_digest,proof_digest,evidence_digest,issued_at,expires_at,state,response_envelope)
 VALUES('tenant-a',$1,'identity.risk.evaluate','rei1_1_'||$2,$3,'phone-password-reset-complete',1,1,$4,$4,$4,$4,
 clock_timestamp()+($5::bigint*interval '1 microsecond')-interval '1 minute',clock_timestamp()+($5::bigint*interval '1 microsecond'),'issued',$6)`,
		command, base64.RawURLEncoding.EncodeToString(digest), user, digest, lifetime.Microseconds(), bytes.Repeat([]byte{seed}, 120))
}

// seedRiskCaptchaEvidence stores one expired CAPTCHA evidence row in state.
func seedRiskCaptchaEvidence(t *testing.T, ctx context.Context, pool *database.Pool, user string, seed byte, state string) {
	t.Helper()
	command := bytes.Repeat([]byte{seed}, 16)
	digest := bytes.Repeat([]byte{seed}, 32)
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.risk.captcha-issue',$2,1,$3)`, command, digest, []byte{1})
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.risk.captcha-issue')`, command)
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO risk_store.captcha_replay_winners(tenant_id,command_id,command_purpose,command_fingerprint,generation,binding_digest,intent_digest,configuration_digest,provider,site,api_profile,configuration_version,reserved_at)
 VALUES('tenant-a',$1,'identity.risk.captcha-issue',$2,1,$2,$2,$2,'turnstile','fixture-site','siteverify-v0','v1',clock_timestamp()-interval '1 minute')`, command, digest)
	riskAnonymizeExec(t, ctx, pool, `INSERT INTO risk_store.captcha_issued_evidence(tenant_id,command_id,command_purpose,user_id,anonymous_flow_id,binding_digest,intent_digest,proof_digest,evidence_digest,key_version,hostname,issued_at,expires_at,state,response_envelope)
 VALUES('tenant-a',$1,'identity.risk.captcha-issue',$2,'',$3,$3,$3,$3,1,'login.example',clock_timestamp()-interval '90 seconds',clock_timestamp()-interval '1 second',$4,$5)`,
		command, user, digest, state, bytes.Repeat([]byte{seed}, 120))
}

// admitRiskAnonymization records the committed admission and pending cascade
// for user, held under a lawful hold, as the kernel coordinator would.
func admitRiskAnonymization(t *testing.T, ctx context.Context, pool *database.Pool, user string, seed byte) identitypostgres.UserAnonymizeCascadeScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command := bytes.Repeat([]byte{seed}, 16)
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + base64.RawURLEncoding.EncodeToString(command))
	event := sha256.Sum256(frame)
	riskAnonymizeExec(t, ctx, pool, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1,privacy_epoch=2,
 privacy_disposition='anonymization-pending',legal_hold=true,legal_hold_version=2 WHERE tenant_id='tenant-a' AND user_id=$1`, user)
	riskAnonymizeExec(t, ctx, pool, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`, command)
	riskAnonymizeExec(t, ctx, pool, `WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('01',32),'hex'),version-1,version,authority_version-1,authority_version,1,2,true,2,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,'identity/risk',1,$4::bytea FROM admitted`, user, string(cascade), command, riskAnonymizeContract.Fingerprint[:], hex.EncodeToString(event[:]))
	return identitypostgres.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: cascade, Generation: 1}
}

func releaseRiskAnonymizeHold(t *testing.T, ctx context.Context, pool *database.Pool, user string) {
	t.Helper()
	riskAnonymizeExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant-a' AND user_id=$1`, user)
}

func riskAnonymizeConfig(t *testing.T, window time.Duration) UserAnonymizeConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizeConfig{Schema: "risk_store", VelocityWindow: window, MaximumDuration: 3 * time.Second, ConsumerContract: riskAnonymizeContract,
		RetentionPolicyVersion: 7, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

func riskEvidenceDigest(t *testing.T, ctx context.Context, pool *database.Pool, user string) string {
	t.Helper()
	var digest string
	if err := pool.Raw().QueryRow(ctx, `SELECT md5(COALESCE((SELECT jsonb_agg(to_jsonb(e) ORDER BY e.record_id)::text FROM risk_store.issued_evidence e WHERE e.user_id=$1),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(e) ORDER BY e.command_id)::text FROM risk_store.captcha_issued_evidence e WHERE e.user_id=$1),''))`, user).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	return digest
}

// Live evidence keeps the consumer pending with a RetryAfter until it
// expires; expired evidence loses its sealed response, the neighbor keeps
// everything, and the consumer acknowledges once.
func TestUserAnonymizeTombstonesExpiredRiskEvidenceAndWaitsForLiveEvidence(t *testing.T) {
	ctx, pool := riskAnonymizeFixture(t)
	seedRiskEvidence(t, ctx, pool, "user-a", 1, -time.Second)
	seedRiskEvidence(t, ctx, pool, "user-a", 2, 3*time.Second)
	seedRiskEvidence(t, ctx, pool, "neighbor", 3, -time.Second)
	seedRiskCaptchaEvidence(t, ctx, pool, "user-a", 4, "finalized")
	seedRiskCaptchaEvidence(t, ctx, pool, "user-a", 5, "issued")
	seedRiskCaptchaEvidence(t, ctx, pool, "neighbor", 6, "finalized")
	neighbor := riskEvidenceDigest(t, ctx, pool, "neighbor")
	scope := admitRiskAnonymization(t, ctx, pool, "user-a", 9)
	worker, err := NewUserAnonymizeContributor(pool, riskAnonymizeConfig(t, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	before := riskEvidenceDigest(t, ctx, pool, "user-a")
	if held, err := worker.Contribute(ctx, scope, 8); err != nil || held.State != UserAnonymizePending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("held anonymization did not stay pending", held.State, err)
	}
	if riskEvidenceDigest(t, ctx, pool, "user-a") != before {
		t.Fatal("held anonymization erased evidence")
	}
	releaseRiskAnonymizeHold(t, ctx, pool, "user-a")
	waiting, err := worker.Contribute(ctx, scope, 8)
	if err != nil || waiting.State != UserAnonymizePending || waiting.Held || waiting.RetryAfter <= 0 || waiting.RetryAfter > 3*time.Second || waiting.Acknowledgement.Valid() {
		t.Fatal("live evidence did not keep the consumer pending with a retry", waiting.State, waiting.RetryAfter, err)
	}
	var live []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT response_envelope FROM risk_store.issued_evidence WHERE command_id=$1`, bytes.Repeat([]byte{2}, 16)).Scan(&live); err != nil || !bytes.Equal(live, bytes.Repeat([]byte{2}, 120)) {
		t.Fatal("live evidence was touched", err)
	}
	time.Sleep(waiting.RetryAfter + 50*time.Millisecond)
	var result UserAnonymizeResult
	for calls := 0; result.State != UserAnonymizeApplied; calls++ {
		if calls > 8 {
			t.Fatal("erasure did not converge", result.State)
		}
		if result, err = worker.Contribute(ctx, scope, 1); err != nil || result.Held {
			t.Fatal("bounded erasure batch", result.State, err)
		}
		if result.State == UserAnonymizePending {
			if result.Acknowledgement.Valid() {
				t.Fatal("pending erasure disclosed an acknowledgement")
			}
			time.Sleep(result.RetryAfter)
		}
	}
	var tombstoned, finished, sealed int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM risk_store.issued_evidence WHERE user_id='user-a' AND response_envelope=decode(repeat('00',100),'hex'))+
 (SELECT count(*) FROM risk_store.captcha_issued_evidence WHERE user_id='user-a' AND state='issued' AND response_envelope=decode(repeat('00',100),'hex')),
 (SELECT count(*) FROM risk_store.captcha_issued_evidence WHERE user_id='user-a' AND state='finalized' AND response_envelope IS NULL),
 (SELECT count(*) FROM risk_store.issued_evidence WHERE user_id='user-a' AND octet_length(response_envelope)=120)`).Scan(&tombstoned, &finished, &sealed); err != nil {
		t.Fatal(err)
	}
	if tombstoned != 3 || finished != 1 || sealed != 0 {
		t.Fatal("expired evidence kept its sealed response", tombstoned, finished, sealed)
	}
	if riskEvidenceDigest(t, ctx, pool, "neighbor") != neighbor {
		t.Fatal("erasure touched another user")
	}
	record := result.Acknowledgement.Record()
	if record.ConsumerID != "identity/risk" || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 5 {
		t.Fatal("acknowledgement shape", record.ConsumerID, record.Status, record.CheckpointVersion)
	}
	wire, _ := result.Acknowledgement.MarshalBinary()
	replay, err := worker.Contribute(ctx, scope, 1)
	replayWire, _ := replay.Acknowledgement.MarshalBinary()
	if err != nil || replay.State != UserAnonymizeApplied || !bytes.Equal(wire, replayWire) {
		t.Fatal("retry did not return the original acknowledgement", err)
	}
	status, err := worker.Status(ctx, scope)
	statusWire, _ := status.MarshalBinary()
	if err != nil || !bytes.Equal(wire, statusWire) {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := worker.ReadUserAnonymizeRiskCompletion(ctx, tx, scope)
	readWire, _ := read.MarshalBinary()
	_ = tx.Rollback(ctx)
	if err != nil || !bytes.Equal(wire, readWire) {
		t.Fatal("completion source did not read the original acknowledgement", err)
	}
	foreign := scope
	foreign.UserID = "neighbor"
	if _, err := worker.Status(ctx, foreign); !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("foreign scope read another checkpoint", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE risk_store.user_anonymizations SET erased=erased+1`); err == nil {
		t.Fatal("completed checkpoint was rewritten")
	}
}

// A user without evidence still waits out the velocity window after
// admission, reporting how long, then acknowledges not-applicable.
func TestUserAnonymizeWaitsOutTheVelocityWindow(t *testing.T) {
	ctx, pool := riskAnonymizeFixture(t)
	scope := admitRiskAnonymization(t, ctx, pool, "empty-user", 9)
	releaseRiskAnonymizeHold(t, ctx, pool, "empty-user")
	worker, err := NewUserAnonymizeContributor(pool, riskAnonymizeConfig(t, 2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := worker.Contribute(ctx, scope, 8)
	if err != nil || waiting.State != UserAnonymizePending || waiting.RetryAfter <= 0 || waiting.RetryAfter > 2*time.Second || waiting.Acknowledgement.Valid() {
		t.Fatal("the velocity window did not keep the consumer pending", waiting.State, waiting.RetryAfter, err)
	}
	time.Sleep(waiting.RetryAfter + 50*time.Millisecond)
	none, err := worker.Contribute(ctx, scope, 8)
	if err != nil || none.State != UserAnonymizeNotApplicable || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable || none.Acknowledgement.Record().CheckpointVersion != 1 {
		t.Fatal("absent evidence did not acknowledge not-applicable after the window", none.State, err)
	}
	// Missing evidence storage is a broken deployment, never not-applicable.
	riskAnonymizeExec(t, ctx, pool, `ALTER TABLE risk_store.issued_evidence RENAME TO issued_evidence_moved`)
	other := admitRiskAnonymization(t, ctx, pool, "user-a", 8)
	releaseRiskAnonymizeHold(t, ctx, pool, "user-a")
	var unavailable identity.UnavailableError
	if _, err := worker.Contribute(ctx, other, 8); !errors.As(err, &unavailable) {
		t.Fatal("missing evidence storage was not unavailable", err)
	}
	riskAnonymizeExec(t, ctx, pool, `ALTER TABLE risk_store.issued_evidence_moved RENAME TO issued_evidence`)
}
