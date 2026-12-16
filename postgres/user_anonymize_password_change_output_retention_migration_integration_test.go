//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePasswordChangeOutputRetentionNativeActiveWriter(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	request, reservation, owner := f.reserve(t, "active-user")
	tx := f.begin(t)
	f.lockWriter(t, tx, request, "active-user")
	if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-opaque-generated-output")); err != nil {
		t.Fatal("installed database barrier rejected an ordinary active-subject writer", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal("ordinary output retention did not commit", err)
	}
	tx = f.begin(t)
	f.lockClaim(t, tx, request)
	if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-opaque-generated-output")); err != nil {
		t.Fatal("exact retained-generation recovery changed under the installed barrier", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestUserAnonymizePasswordChangeOutputRetentionNativeMigrationLockBudget(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := passwordChangeOutputRetentionHistory(t)
	installUnlinkPreparationHistory(t, ctx, pool, base)
	history, err := (UserAnonymizePasswordChangeOutputRetentionMigrationSource{Base: base, Version: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(blocker) }()
	if _, err := blocker.Exec(ctx, `LOCK TABLE identity.commands IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	install, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(install) }()
	_, err = install.Exec(ctx, history[len(history)-1].UpSQL())
	var locked *pgconn.PgError
	if !errors.As(err, &locked) || locked.Code != "55P03" {
		t.Fatal("metadata installation queued behind an ordinary writer", err)
	}
	if err := install.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.to_regprocedure('identity.guard_password_change_output_retention()') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("refused metadata phase left a partial retention barrier", err)
	}
	installUnlinkPreparationHistory(t, ctx, pool, historicalPhoneRetirementHistorySource(history))
}

func TestUserAnonymizePasswordChangeOutputRetentionNativeHeldActiveWriter(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	request, reservation, owner := f.reserve(t, "held-user")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=2
 WHERE tenant_id='output-retention' AND user_id='held-user'`); err != nil {
		t.Fatal(err)
	}
	tx := f.begin(t)
	f.lockWriter(t, tx, request, "held-user")
	if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-held-output")); err != nil {
		t.Fatal("preservation hold became an unrelated active-account writer denial", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestUserAnonymizePasswordChangeOutputRetentionNativeSuspensionFirst(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	request, reservation, owner := f.reserve(t, "admission-first")
	admission := f.begin(t)
	if _, err := admission.Exec(f.ctx, passwordChangeOutputRetentionSuspendSQL, "admission-first"); err != nil {
		t.Fatal(err)
	}
	writer := f.begin(t)
	if disposition, err := lockCommandClaim(f.ctx, writer, request, f.keys); err != nil || disposition != claimReplay {
		t.Fatal("ordinary original claim could not be recovered", disposition, err)
	}
	// This is the existing inner writer, under the installed defensive barrier.
	// No absent-barrier write is executed. The trigger must not wait for the
	// root while this transaction already owns the output journal row.
	traced := &passwordChangeOutputRetentionTx{Tx: writer}
	if err := retainJournalPreparation(f.ctx, traced, request, reservation, owner, []byte("synthetic-late-output")); err == nil || traced.sqlState != "55P03" {
		t.Fatal("late ordinary writer did not refuse root-lock contention immediately", traced.sqlState, err)
	}
	if err := writer.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := admission.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	writer = f.begin(t)
	f.lockClaim(t, writer, request)
	traced = &passwordChangeOutputRetentionTx{Tx: writer}
	if err := retainJournalPreparation(f.ctx, traced, request, reservation, owner, []byte("synthetic-late-output")); err == nil || traced.sqlState != "23514" {
		t.Fatal("committed suspension did not refuse new protected output", traced.sqlState, err)
	}
	if err := writer.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(request.commandID))
	var present bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(request.tenant), request.purpose, key).Scan(&present); err != nil || present {
		t.Fatal("refused late retention changed output custody", present, err)
	}
}

func TestUserAnonymizePasswordChangeOutputRetentionNativeWriterFirst(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	request, reservation, owner := f.reserve(t, "writer-first")
	writer := f.begin(t)
	f.lockWriter(t, writer, request, "writer-first")
	if err := retainJournalPreparation(f.ctx, writer, request, reservation, owner, []byte("synthetic-preexisting-output")); err != nil {
		t.Fatal("ordinary writer lost its existing active-subject admission", err)
	}
	admission := f.begin(t)
	finished := make(chan error, 1)
	call, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	joined := false
	defer func() {
		cancel()
		_ = rollbackPreparation(writer)
		if !joined {
			<-finished
		}
		_ = rollbackPreparation(admission)
	}()
	go func() {
		_, err := admission.Exec(call, passwordChangeOutputRetentionSuspendSQL, "writer-first")
		finished <- err
	}()
	wait, stop := context.WithTimeout(f.ctx, time.Second)
	defer stop()
	for {
		var blocked bool
		if err := f.pool.Raw().QueryRow(wait, `SELECT $1::integer=ANY(pg_catalog.pg_blocking_pids($2::integer))`, int32(writer.Conn().PgConn().PID()), int32(admission.Conn().PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal("suspension did not reach the existing root lock", err)
		}
		if blocked {
			break
		}
		select {
		case err := <-finished:
			joined = true
			t.Fatal("suspension did not serialize behind ordinary output retention", err)
		case <-wait.Done():
			t.Fatal("suspension never reached the ordinary writer root lock")
		case <-time.After(time.Millisecond):
		}
	}
	if err := writer.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		joined = true
		t.Fatal("suspension failed after the existing writer committed", err)
	}
	joined = true
	if err := admission.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	// Existing exact-generation recovery neither creates output nor invokes a
	// new writer admission. The independent disposal guard owns later erasure.
	recovery := f.begin(t)
	f.lockClaim(t, recovery, request)
	if err := retainJournalPreparation(f.ctx, recovery, request, reservation, owner, []byte("synthetic-preexisting-output")); err != nil {
		t.Fatal("new retention barrier changed exact retained-output recovery", err)
	}
	if err := recovery.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestUserAnonymizePasswordChangeOutputRetentionNativeDisposalCompatibility(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	request, reservation, owner := f.reserve(t, "active-user")
	tx := f.begin(t)
	f.lockWriter(t, tx, request, "active-user")
	if err := retainJournalPreparation(f.ctx, tx, request, reservation, owner, []byte("synthetic-committed-output")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(request.commandID))
	marker := make([]byte, 16)
	for i := range marker {
		marker[i] = 2
	}
	markerID := identity.CommandID(base64.RawURLEncoding.EncodeToString(marker))
	scope := UserAnonymizeCascadeScope{TenantID: request.tenant, UserID: "active-user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizePasswordChangeOutputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	// This local fixture models already committed native replacement/admission
	// custody. It does not replace the ordinary output writer or authenticate a
	// Password request; no cryptographic or whole-admission claim follows.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete')),
 user_id identity.directory_id NOT NULL,credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),CHECK(after_version=before_version+1));
UPDATE identity.commands SET state='committed',terminal_class='committed',terminal_at=updated_at,
 result_version=1,result=decode('a0','hex'),command_plan=decode('a0','hex') WHERE command_id=$1;
INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 VALUES('output-retention',$1,'identity.password.change','active-user','password',1,2,decode(repeat('03',32),'hex'));
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($2,'output-retention','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($2,'output-retention','identity.user.anonymize','committed',1,1,$2,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
UPDATE identity.users SET status='suspended',version=2,authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id='output-retention' AND user_id='active-user';
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('output-retention',$3,1,'active-user',$2,'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$4,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT 'output-retention',$3,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($5::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);`,
		pgx.QueryExecModeSimpleProtocol, key, marker, string(scope.CascadeID), lifecycleEventID(markerID, 0), manifest); err != nil {
		t.Fatal("populate exact local committed replacement and pending consumer", err)
	}
	readOutput := func() bool {
		t.Helper()
		var present bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, key).Scan(&present); err != nil {
			t.Fatal(err)
		}
		return present
	}
	tx = f.begin(t)
	if got, err := StageUserAnonymizePasswordChangeOutputErasure(f.ctx, tx, scope, request.commandID, selection); err != nil || got.Status != UserAnonymizePasswordChangeOutputStaged {
		t.Fatal("installed retention barrier changed exact output disposal", got, err)
	}
	if err := tx.Rollback(f.ctx); err != nil || !readOutput() {
		t.Fatal("rollback failed to retain original output", err)
	}
	tx = f.begin(t)
	if got, err := StageUserAnonymizePasswordChangeOutputErasure(f.ctx, tx, scope, request.commandID, selection); err != nil || got.Status != UserAnonymizePasswordChangeOutputStaged {
		t.Fatal("exact disposal could not be restaged", got, err)
	}
	if err := tx.Commit(f.ctx); err != nil || readOutput() {
		t.Fatal("exact disposal did not commit", err)
	}
	tx = f.begin(t)
	if got, err := StageUserAnonymizePasswordChangeOutputErasure(f.ctx, tx, scope, request.commandID, selection); err != nil || got.Status != UserAnonymizePasswordChangeOutputStaged {
		t.Fatal("exact committed disposal recovery changed", got, err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

const passwordChangeOutputRetentionSuspendSQL = `UPDATE identity.users
 SET status='suspended',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,privacy_disposition='anonymization-pending'
 WHERE tenant_id='output-retention' AND user_id=$1`

type passwordChangeOutputRetentionTx struct {
	pgx.Tx
	sqlState string
}

func (tx *passwordChangeOutputRetentionTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	tag, err := tx.Tx.Exec(ctx, query, args...)
	var native *pgconn.PgError
	if errors.As(err, &native) {
		tx.sqlState = native.Code
	}
	return tag, err
}

type passwordChangeOutputRetentionFixture struct {
	ctx  context.Context
	pool *database.Pool
	keys claimKeys
}

func passwordChangeOutputRetentionDatabase(t *testing.T) passwordChangeOutputRetentionFixture {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	base := passwordChangeOutputRetentionHistory(t)
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizePasswordChangeOutputRetentionMigrationSource{Base: base, Version: 25})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('output-retention','active-user','active',1),('output-retention','held-user','active',1),
 ('output-retention','writer-first','active',1),('output-retention','admission-first','active',1);
INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES('output-retention',decode(repeat('01',32),'hex'));`); err != nil {
		t.Fatal("populate synthetic ordinary native writer identities", err)
	}
	return passwordChangeOutputRetentionFixture{ctx: ctx, pool: pool, keys: claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}}
}

func (f passwordChangeOutputRetentionFixture) begin(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	return tx
}

func (f passwordChangeOutputRetentionFixture) lockWriter(t *testing.T, tx pgx.Tx, request claimRequest, subject string) {
	t.Helper()
	f.lockClaim(t, tx, request)
	var active int
	if err := tx.QueryRow(f.ctx, lockActivePasswordPreparationUserSQL, string(request.tenant), subject).Scan(&active); err != nil {
		t.Fatal("native writer could not acquire its existing root lock", err)
	}
}

func (f passwordChangeOutputRetentionFixture) lockClaim(t *testing.T, tx pgx.Tx, request claimRequest) {
	t.Helper()
	if disposition, err := lockCommandClaim(f.ctx, tx, request, f.keys); err != nil || disposition != claimReplay {
		t.Fatal("native writer could not acquire its original claim", disposition, err)
	}
}

// This models the real native journal and immutable keyed subject boundary,
// not Password cryptography or a public Change invocation. Only harmless opaque
// bytes are retained. The barrier is installed before every fixture write.
func (f passwordChangeOutputRetentionFixture) reserve(t *testing.T, subject string) (claimRequest, journalReservation, [16]byte) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(id))
	request := claimRequest{commandID: id, tenant: "output-retention", purpose: passwordChangeOutputPurpose, canonical: []byte{0xa0}, safeFields: []byte{0xa0}}
	tx := f.begin(t)
	if _, err := tx.Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES('output-retention','output-retention',$1,'user','POST','identity.password.change',
 $2,$3,decode(repeat('01',32),'hex'),1,decode('a0','hex'),$4,decode(repeat('09',64),'hex'))`,
		subject, append(append([]byte(nil), key...), key...), key, passwordChangeInputPreparationIdentity[:]); err != nil {
		t.Fatal("retain the original native keyed subject", err)
	}
	disposition, err := lockCommandClaim(f.ctx, tx, request, f.keys)
	if err != nil || disposition != claimNew {
		t.Fatal("reserve the original command claim", disposition, err)
	}
	owner := [16]byte{1}
	reservation, err := reservePreparationJournal(f.ctx, tx, request, disposition, owner, time.Minute, 2)
	if err != nil || !reservation.generate {
		t.Fatal("reserve the original admitted output generation", err)
	}
	if err := startJournalPreparation(f.ctx, tx, request, reservation.journal, owner); err != nil {
		t.Fatal("start the original admitted generation", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return request, reservation.journal, owner
}
