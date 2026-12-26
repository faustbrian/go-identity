//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type oauthAnonymizationFixture struct {
	ctx  context.Context
	db   *pgx.Conn
	pool *database.Pool
}

// The fixture installs the real kernel account, privacy and anonymization
// histories and the real RP token vault and unlink revocation histories, then
// seeds two users with opaque custody. Real admission runs in the kernel; the
// cascade rows are staged exactly as it leaves them.
func newOAuthAnonymizationFixture(t *testing.T) oauthAnonymizationFixture {
	t.Helper()
	ctx, db := rpMigrationDatabase(t)
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 30}, Version: 31}
	privacy := kernel.PrivacyExportMigrationSource{Base: accounts, Version: 40}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 41, ValidationVersion: 42}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 43}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() > 9 {
			if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install kernel prerequisites", migration.Version(), err)
			}
		}
	}
	for _, source := range []migrations.Source{
		MigrationSource{Schema: "oauth_rp", Version: 100},
		TokenVaultMigrationSource{Schema: "oauth_rp", Version: 101},
		UnlinkRevocationMigrationSource{Schema: "oauth_rp", Version: 102},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install RP history", step.Version(), err)
			}
		}
	}
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','user-a','active',1),('tenant','user-b','active',1)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(p||u),'hex'),'tenant',p,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM unnest(ARRAY['identity.account.link-token','identity.account.link-start','identity.account.unlink']) p CROSS JOIN unnest(ARRAY['user-a','user-b','user-a-2']) u`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims`,
		`INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT 'tenant',u,'account-'||u,'github','https://github.com',u,
 sha256(convert_to('6:github18:https://github.com'||octet_length(u)::text||':'||u,'UTF8')),5,7,true FROM unnest(ARRAY['user-a','user-b']) u`,
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,'credential-'||user_id,3,'identity/oauth',11,true FROM identity.users`,
		`INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 SELECT tenant_id,user_id,'credential-'||user_id,account_id FROM identity.accounts`,
		`INSERT INTO oauth_rp.token_sets(tenant_id,user_id,account_id,provider_id,issuer,client_id,configuration_version,account_version,social_link_version,version,social_connection_version,
 requested_scopes,granted_scopes,scope_reported,received_at_seconds,received_at_nanoseconds,access_expires_at_seconds,access_expires_at_nanoseconds,token_ciphertext,origin_operation,origin_command_id)
 SELECT tenant_id,user_id,account_id,provider,issuer,'registered-client',3,5,7,2,2,ARRAY['openid'],ARRAY['openid'],true,
 1794650400,0,1794650460,0,convert_to('token-'||user_id,'UTF8'),'identity.account.link-token',decode(md5('identity.account.link-token'||user_id),'hex') FROM identity.accounts`,
		`INSERT INTO oauth_rp.transactions(tenant_id,transaction_id,origin_command_id,operation,user_id,session_id,session_version,provider_id,configuration_version,
 issuer,client_id,redirect_uri,response_mode,state_key_version,state_digest,pkce_key_version,pkce_commitment,pkce_ciphertext,state_proof_ciphertext,binding_ciphertext,
 issued_at,expires_at,version)
 SELECT 'tenant','txn-'||u,decode(md5('identity.account.link-start'||u),'hex'),'identity.account.link-start',u,'session-'||u,1,'github',3,
 'https://github.com','registered-client','https://rp.example/callback','query',1,sha256(convert_to('state-'||u,'UTF8')),1,sha256(convert_to('pkce-'||u,'UTF8')),
 decode('01','hex'),decode('02','hex'),decode('03','hex'),clock_timestamp(),clock_timestamp()+interval '5 minutes',1 FROM unnest(ARRAY['user-a','user-b']) u`,
		`WITH stamp AS (SELECT clock_timestamp() AS now)
 INSERT INTO oauth_rp.unlink_revocations(tenant_id,user_id,account_id,command_id,previous_version,result_version,
 provider_id,issuer,client_id,configuration_version,account_version,social_link_version,version,social_connection_version,
 requested_scopes,granted_scopes,scope_reported,received_at_seconds,received_at_nanoseconds,
 token_ciphertext,configuration_digest,state,staged_at,expires_at)
 SELECT 'tenant',u,'account-old-'||u,decode(md5('identity.account.unlink'||u),'hex'),5,6,'github','https://github.com','registered-client',3,5,7,2,2,
 ARRAY['openid'],ARRAY['openid'],true,1794650400,0,decode('04','hex'),decode(repeat('02',32),'hex'),'pending',stamp.now,stamp.now+interval '4 minutes'
 FROM unnest(ARRAY['user-a','user-b']) u CROSS JOIN stamp`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal("seed OAuth custody", err)
		}
	}
	pool, err := database.Connect(ctx, database.Config{DSN: db.Config().ConnString(), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = db.Config().Database
		return nil
	}})
	if err != nil {
		t.Fatal("owned primary pool unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if pool.Close(bounded) != nil {
			t.Error("owned pool cleanup failed")
		}
	})
	return oauthAnonymizationFixture{ctx: ctx, db: db, pool: pool}
}

func (f oauthAnonymizationFixture) install(t *testing.T) {
	t.Helper()
	steps, err := (UserAnonymizeMigrationSource{Schema: "oauth_rp", Version: 200}).Load(f.ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load the anonymization history", err)
	}
	for _, step := range steps {
		if _, err := f.db.Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install the anonymization history", step.Version(), err)
		}
	}
}

// admit stages the retained committed anonymization journal and the pending
// cascade with a frozen "identity/oauth" consumer.
func (f oauthAnonymizationFixture) admit(t *testing.T, user identity.UserID) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	return f.admitFor(t, user, "identity/oauth")
}

// admitFor stages the cascade with the named frozen consumer.
func (f oauthAnonymizationFixture) admitFor(t *testing.T, user identity.UserID, consumer string) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte("\xa4\x65class\x69lifecycle\x65index\x00\x67profile\x75identity-effect-id-v1\x6acommand_id\x76" + string(command))
	event := sha256.Sum256(frame)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('01','hex'))
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity.commands(tenant_id,purpose,command_id,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT tenant_id,purpose,command_id,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claim`, []any{raw}},
		{`UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1,
 privacy_epoch=privacy_epoch+1,privacy_disposition='anonymization-pending' WHERE tenant_id='tenant' AND user_id=$1`, []any{string(user)}},
		{`WITH admitted AS (
 INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('01',32),'hex'),
 version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,
 legal_hold,legal_hold_version,7,$4,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id='tenant' AND user_id=$1
 RETURNING tenant_id,cascade_id,generation
 ) INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT tenant_id,cascade_id,generation,0,$5,1,decode(repeat('41',32),'hex') FROM admitted`, []any{string(user), string(cascade), raw, hex.EncodeToString(event[:]), consumer}},
	} {
		if _, err := f.db.Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed the pending cascade", err)
		}
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: user, CascadeID: cascade, Generation: 1}
}

func oauthAnonymizationConfig(t *testing.T) UserAnonymizationConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizationConfig{Schema: "oauth_rp", ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte(bytes.Repeat([]byte{0x41}, 32))},
		RetentionPolicyVersion: 7, CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key}, MaximumDuration: 4 * time.Second}
}

type oauthAnonymizationCustody struct {
	disposition, reason, state string
	token, source, digest      []byte
	account                    string
	secretsErased              bool
}

func (f oauthAnonymizationFixture) custody(t *testing.T, user string) oauthAnonymizationCustody {
	t.Helper()
	var c oauthAnonymizationCustody
	var reason *string
	if err := f.db.QueryRow(f.ctx, `SELECT v.local_disposition,v.erasure_reason,v.token_ciphertext,v.erasure_source,v.erasure_ciphertext_digest,v.account_id,
 (SELECT secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL FROM oauth_rp.transactions WHERE tenant_id='tenant' AND user_id=$1),
 (SELECT state FROM oauth_rp.unlink_revocations WHERE tenant_id='tenant' AND user_id=$1)
 FROM oauth_rp.token_sets v WHERE v.tenant_id='tenant' AND v.user_id=$1`, user).
		Scan(&c.disposition, &reason, &c.token, &c.source, &c.digest, &c.account, &c.secretsErased, &c.state); err != nil {
		t.Fatal("read custody", err)
	}
	if reason != nil {
		c.reason = *reason
	}
	return c
}

// A cascade admitted before the consumer's history exists completes once it is
// installed: a hold erases and records nothing; the consumer crypto-erases the
// user's token set with the cascade as its source, keeping the row and its
// linkage, erases open transaction secrets, settles staged unlink revocations
// as not sent and records one signed applied acknowledgement in the same
// transaction. Refresh reads then deny the erased set, repeats return the
// original, the record and tombstone are immutable and another user is untouched.
func TestUserAnonymizationErasesCustodyAndAcknowledgesOnce(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	scope := f.admit(t, "user-a")
	early, err := NewUserAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := early.Complete(f.ctx, scope); err == nil {
		t.Fatal("completion succeeded without its history")
	}
	f.install(t)
	worker, err := NewUserAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.Status(f.ctx, scope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an unacknowledged scope reported an acknowledgement", err)
	}
	unacknowledged, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = worker.ReadUserAnonymizeOAuthCompletion(f.ctx, unacknowledged, scope)
	_ = unacknowledged.Rollback(f.ctx)
	if !errors.Is(err, ErrUserAnonymizationAcknowledgementAbsent) || !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the completion source did not report the absent acknowledgement as pending", err)
	}
	setHold := func(held bool) {
		t.Helper()
		if _, err := f.db.Exec(f.ctx, `UPDATE identity.users SET legal_hold=$1,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $1 THEN 1 ELSE 0 END WHERE tenant_id='tenant' AND user_id='user-a'`, held); err != nil {
			t.Fatal(err)
		}
	}
	setHold(true)
	if got, err := worker.Complete(f.ctx, scope); err != nil || got.State != UserAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a hold did not leave the scope unacknowledged", err)
	}
	before := f.custody(t, "user-a")
	if before.disposition != "retained" || before.secretsErased || before.state != "pending" {
		t.Fatal("a held scope erased custody")
	}
	setHold(false)
	if _, err := f.db.Exec(f.ctx, `UPDATE oauth_rp.unlink_revocations SET state='invoking',invocation_id=decode(repeat('05',16),'hex'),invocation_until=staged_at+interval '1 minute' WHERE user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Complete(f.ctx, scope); !errors.As(err, new(identity.UnavailableError)) || got.Acknowledgement.Valid() {
		t.Fatal("an in-flight provider revocation did not make completion retryable", err)
	}
	if f.custody(t, "user-a").disposition != "retained" {
		t.Fatal("a refused completion erased custody")
	}
	if _, err := f.db.Exec(f.ctx, `UPDATE oauth_rp.unlink_revocations SET state='pending',invocation_id=NULL,invocation_until=NULL WHERE user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	got, err := worker.Complete(f.ctx, scope)
	if err != nil || got.State != UserAnonymizationApplied || !got.Acknowledgement.Valid() {
		t.Fatal("the consumer did not acknowledge", err)
	}
	r := got.Acknowledgement.Record()
	if r.ConsumerID != "identity/oauth" || r.CascadeID != scope.CascadeID || r.Generation != 1 || r.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the acknowledgement bound another scope or status")
	}
	after := f.custody(t, "user-a")
	cascade, _ := base64.RawURLEncoding.DecodeString(string(scope.CascadeID))
	tokenDigest := sha256.Sum256([]byte("token-user-a"))
	if after.disposition != "erased" || after.reason != "user-anonymized" || after.token != nil || !bytes.Equal(after.source, cascade) ||
		!bytes.Equal(after.digest, tokenDigest[:]) || after.account != before.account || !after.secretsErased || after.state != "not_sent" {
		t.Fatal("anonymization did not erase the user's custody while keeping its linkage", after)
	}
	if other := f.custody(t, "user-b"); other.disposition != "retained" || other.secretsErased || other.state != "pending" {
		t.Fatal("anonymization changed another user's custody")
	}
	if err := f.db.QueryRow(f.ctx, providerRefreshVaultReadSQL("oauth_rp"), "tenant", "user-a", "account-user-a").Scan(new(string)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("the refresh read admitted an erased token set", err)
	}
	f.requireProviderInfo(t, "user-b", true)
	f.requireProviderInfo(t, "user-a", false)
	repeated, err := worker.Complete(f.ctx, scope)
	if err != nil || repeated.State != UserAnonymizationApplied || repeated.Acknowledgement.Record() != r {
		t.Fatal("a repeat did not return the original acknowledgement", err)
	}
	setHold(true)
	if held, err := worker.Complete(f.ctx, scope); err != nil || held.State != UserAnonymizationApplied || held.Acknowledgement.Record() != r {
		t.Fatal("a later hold hid the recorded acknowledgement", err)
	}
	setHold(false)
	status, err := worker.Status(f.ctx, scope)
	if err != nil || status.Acknowledgement.Record() != r {
		t.Fatal("status did not return the original acknowledgement", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := worker.ReadUserAnonymizeOAuthCompletion(f.ctx, tx, scope)
	_ = tx.Rollback(f.ctx)
	if err != nil || completion.Record() != r {
		t.Fatal("the completion source did not return the original acknowledgement", err)
	}
	for name, statement := range map[string]string{
		"delete acknowledgement": `DELETE FROM oauth_rp.user_anonymize_acknowledgements`,
		"restore token":          `UPDATE oauth_rp.token_sets SET local_disposition='retained',token_ciphertext=decode('01','hex'),erasure_reason=NULL,erasure_source=NULL,erasure_at=NULL,erasure_ciphertext_digest=NULL WHERE user_id='user-a'`,
		"delete tombstone":       `DELETE FROM oauth_rp.token_sets WHERE user_id='user-a'`,
		"forge erasure":          `UPDATE oauth_rp.token_sets SET local_disposition='erased',token_ciphertext=NULL,erasure_reason='user-anonymized',erasure_source=decode(repeat('07',16),'hex'),erasure_at=now(),erasure_ciphertext_digest=decode(repeat('00',32),'hex') WHERE user_id='user-b'`,
		"insert erased":          `INSERT INTO oauth_rp.token_sets SELECT * FROM oauth_rp.token_sets WHERE user_id='user-a' ON CONFLICT DO NOTHING`,
	} {
		if _, err := f.db.Exec(f.ctx, statement); err == nil {
			t.Fatal("an immutable record accepted", name)
		}
	}
	wrong := scope
	wrong.Generation++
	if _, err := worker.Complete(f.ctx, wrong); err == nil {
		t.Fatal("a foreign generation was acknowledged")
	}
}

func TestNewUserAnonymizationRefusesIncompleteConfiguration(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	valid := func() UserAnonymizationConfig {
		return UserAnonymizationConfig{Schema: "oauth_rp", ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}},
			RetentionPolicyVersion: 7, CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key}, MaximumDuration: time.Second}
	}
	pool := f.pool
	if _, err := NewUserAnonymization(pool, valid()); err != nil {
		t.Fatal("refused a valid configuration", err)
	}
	for name, mutate := range map[string]func(*UserAnonymizationConfig){
		"schema":            func(c *UserAnonymizationConfig) { c.Schema = "identity" },
		"contract version":  func(c *UserAnonymizationConfig) { c.ConsumerContract.Version = 0 },
		"fingerprint":       func(c *UserAnonymizationConfig) { c.ConsumerContract.Fingerprint = [32]byte{} },
		"retention":         func(c *UserAnonymizationConfig) { c.RetentionPolicyVersion = 0 },
		"current key":       func(c *UserAnonymizationConfig) { c.CurrentKeyVersion = 4 },
		"zero key version":  func(c *UserAnonymizationConfig) { c.RetainedKeys[0] = key },
		"zero key":          func(c *UserAnonymizationConfig) { c.RetainedKeys[3] = identity.LifecycleAcknowledgementEvidenceKey{} },
		"no keys":           func(c *UserAnonymizationConfig) { c.RetainedKeys = nil },
		"zero duration":     func(c *UserAnonymizationConfig) { c.MaximumDuration = 0 },
		"excessive timeout": func(c *UserAnonymizationConfig) { c.MaximumDuration = 2 * time.Minute },
	} {
		config := valid()
		mutate(&config)
		if _, err := NewUserAnonymization(pool, config); err == nil {
			t.Fatal("accepted invalid configuration", name)
		}
	}
	if _, err := NewUserAnonymization(nil, valid()); err == nil {
		t.Fatal("accepted a nil pool")
	}
}

// requireProviderInfo runs the provider-info metadata read for the user's
// exact current tuple, with the user made active again inside a rolled-back
// transaction so only token custody decides the result.
func (f oauthAnonymizationFixture) requireProviderInfo(t *testing.T, user string, admitted bool) {
	t.Helper()
	tx, err := f.db.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	var authority, identifier, credential uint64
	if err := tx.QueryRow(f.ctx, `UPDATE identity.users SET status='active',privacy_disposition='idle' WHERE tenant_id='tenant' AND user_id=$1
 RETURNING authority_version::text::bigint,identifier_version::text::bigint,credential_version::text::bigint`, user).Scan(&authority, &identifier, &credential); err != nil {
		t.Fatal("reactivate inside the probe", err)
	}
	id := identity.UserID(user)
	admission := kernel.ProviderAccountAdmission{
		Account:           identity.Account{TenantID: "tenant", UserID: id, ID: identity.AccountID("account-" + user), Provider: "github", Issuer: "https://github.com", Subject: user, Version: 5},
		SocialLinkVersion: 7,
		Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{TenantID: "tenant", UserID: id, ID: identity.CredentialID("credential-" + user), Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 11},
			UserAuthorityVersion: authority, IdentifierAuthorityVersion: identifier, CredentialAuthorityVersion: credential},
	}
	err = tx.QueryRow(f.ctx, providerInfoMetadataSQL("oauth_rp"), providerInfoMetadataArgs(admission)...).Scan(new(string), new(time.Time))
	if admitted && err != nil || !admitted && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("provider-info admission for", user, "is not", admitted, err)
	}
}

// A claim that locks a pending revocation and starts invoking before the
// consumer reads it is seen once it commits: the consumer waits on the row,
// then refuses as retryable instead of acknowledging over a live token.
func TestUserAnonymizationWaitsForAConcurrentRevocationClaim(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	f.install(t)
	scope := f.admit(t, "user-a")
	worker, err := NewUserAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	claim, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = claim.Rollback(f.ctx) }()
	if _, err := claim.Exec(f.ctx, `SELECT 1 FROM oauth_rp.unlink_revocations WHERE user_id='user-a' AND state='pending' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := claim.Exec(f.ctx, `UPDATE oauth_rp.unlink_revocations SET state='invoking',invocation_id=decode(repeat('05',16),'hex'),invocation_until=staged_at+interval '1 minute' WHERE user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := worker.Complete(f.ctx, scope)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("completion did not wait for the claimed revocation", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := claim.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("completion acknowledged over an invoking revocation", err)
	}
	if _, err := worker.Status(f.ctx, scope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an acknowledgement was recorded", err)
	}
}

// The identity/oauth consumer has no not-applicable variant, so it never reads
// a not-applicable record as its own, even one signed with its keys.
func TestUserAnonymizationRefusesANotApplicableRecord(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	f.install(t)
	scope := f.admit(t, "user-a")
	forged, err := newAnonymizationLedger(f.pool, oauthAnonymizationConfig(t), oauthAnonymizationConsumerID, "user_anonymize_acknowledgements",
		identity.LifecycleAcknowledgementNotApplicable, identity.LifecycleAcknowledgementNotApplicable)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forged.complete(f.ctx, scope, func(ctx context.Context, _ pgx.Tx, _ kernel.UserAnonymizeCascadeScope, _ []byte) error {
		return ctx.Err()
	}); err != nil {
		t.Fatal("seal a not-applicable record with the consumer's own keys", err)
	}
	worker, err := NewUserAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.Status(f.ctx, scope); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("the identity/oauth consumer read a not-applicable record as its own", err)
	}
	if _, err := worker.Complete(f.ctx, scope); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("the identity/oauth consumer completed over a not-applicable record", err)
	}
}
