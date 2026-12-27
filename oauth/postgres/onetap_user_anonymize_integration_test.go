//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// newOneTapAnonymizationFixture installs the real kernel account, privacy and
// anonymization histories and the real One Tap grant histories, then seeds two
// users' link custody, an anonymous sign-in grant and an open transaction.
func newOneTapAnonymizationFixture(t *testing.T) oauthAnonymizationFixture {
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
		MigrationSource{Schema: "onetap_rp", Version: 100},
		OneTapCallbackGrantMigrationSource{Schema: "onetap_rp", Version: 101},
		OneTapLinkCallbackGrantMigrationSource{Schema: "onetap_rp", Version: 102},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := db.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install One Tap history", step.Version(), err)
			}
		}
	}
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','user-a','active',1),('tenant','user-b','active',1)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('onetap-'||f),'hex'),'tenant','identity.oauth.onetap-start',decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM unnest(ARRAY['a-open','a-erased','b-open','anonymous']) f`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims`,
		`INSERT INTO onetap_rp.onetap_callback_grants(tenant_id,flow_id,origin_command_id,origin_operation,issued_at,expires_at,proof_ciphertext,origin_user_id)
 SELECT 'tenant',decode(md5('flow-'||f),'hex'),decode(md5('onetap-'||f),'hex'),'identity.oauth.onetap-start',clock_timestamp(),clock_timestamp()+interval '5 minutes',
 convert_to('proof-'||f,'UTF8'),u FROM (VALUES('a-open','user-a'),('a-erased','user-a'),('b-open','user-b'),('anonymous',NULL)) v(f,u)`,
		`UPDATE onetap_rp.onetap_callback_grants SET proof_ciphertext=NULL,erased_at=issued_at WHERE flow_id=decode(md5('flow-a-erased'),'hex')`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(md5('link-start-user-a'),'hex'),'tenant','identity.account.link-start',decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(md5('link-start-user-a'),'hex'),'tenant','identity.account.link-start')`,
		`INSERT INTO onetap_rp.transactions(tenant_id,transaction_id,origin_command_id,operation,user_id,session_id,session_version,provider_id,configuration_version,
 issuer,client_id,redirect_uri,response_mode,state_key_version,state_digest,pkce_key_version,pkce_commitment,pkce_ciphertext,state_proof_ciphertext,binding_ciphertext,
 issued_at,expires_at,version)
 VALUES('tenant','txn-user-a',decode(md5('link-start-user-a'),'hex'),'identity.account.link-start','user-a','session-user-a',1,'issuer',3,
 'https://issuer.example','registered-client','https://rp.example/callback','query',1,sha256(convert_to('state','UTF8')),1,sha256(convert_to('pkce','UTF8')),
 decode('01','hex'),decode('02','hex'),decode('03','hex'),clock_timestamp(),clock_timestamp()+interval '5 minutes',1)`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			t.Fatal("seed One Tap custody", err)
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

type oneTapAnonymizationGrant struct {
	user   *string
	erased bool
	proof  bool
}

func oneTapAnonymizationGrantState(t *testing.T, f oauthAnonymizationFixture, flow string) oneTapAnonymizationGrant {
	t.Helper()
	var g oneTapAnonymizationGrant
	if err := f.db.QueryRow(f.ctx, `SELECT origin_user_id,erased_at IS NOT NULL,proof_ciphertext IS NOT NULL FROM onetap_rp.onetap_callback_grants
 WHERE tenant_id='tenant' AND flow_id=decode(md5('flow-'||$1),'hex')`, flow).Scan(&g.user, &g.erased, &g.proof); err != nil {
		t.Fatal("read One Tap grant", err)
	}
	return g
}

// The identity/oauth/onetap consumer erases the user's link custody and
// removes the user from their grants, erases their open transaction secrets,
// and records one signed applied acknowledgement in the same transaction. A
// hold erases and records nothing, a repeat returns the original, the kernel
// completion source reads it, and another user's link flow and the anonymous
// sign-in grant are untouched.
func TestOneTapUserAnonymizationErasesLinkCustodyAndAcknowledgesOnce(t *testing.T) {
	f := newOneTapAnonymizationFixture(t)
	scope := f.admitFor(t, "user-a", "identity/oauth/onetap")
	config := oauthAnonymizationConfig(t)
	config.Schema = "onetap_rp"
	early, err := NewOneTapUserAnonymization(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := early.Complete(f.ctx, scope); err == nil {
		t.Fatal("completion succeeded without its history")
	}
	steps, err := (OneTapUserAnonymizeMigrationSource{Schema: "onetap_rp", Version: 200}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the One Tap anonymization history", err)
	}
	if _, err := f.db.Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the One Tap anonymization history", err)
	}
	index, err := (OneTapUserAnonymizeUserIndexMigrationSource{Schema: "onetap_rp", Version: 1}).Load(f.ctx)
	if err != nil || len(index) != 1 || index[0].TransactionMode() != migrations.TransactionModeNone ||
		!strings.Contains(index[0].UpSQL(), "CREATE INDEX CONCURRENTLY") {
		t.Fatal("the user index must build concurrently outside a transaction", err)
	}
	if _, err := f.db.Exec(f.ctx, index[0].UpSQL()); err != nil {
		t.Fatal("install the concurrent One Tap user index", err)
	}
	var valid bool
	if err := f.db.QueryRow(f.ctx, `SELECT indisvalid FROM pg_catalog.pg_index WHERE indexrelid='onetap_rp.onetap_callback_grants_origin_user'::regclass`).Scan(&valid); err != nil || !valid {
		t.Fatal("the concurrent One Tap user index is not valid", err)
	}
	worker, err := NewOneTapUserAnonymization(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.Status(f.ctx, scope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an unacknowledged scope reported an acknowledgement", err)
	}
	if _, err := f.db.Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id='tenant' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Complete(f.ctx, scope); err != nil || got.State != UserAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a hold did not leave the scope unacknowledged", err)
	}
	if g := oneTapAnonymizationGrantState(t, f, "a-open"); g.user == nil || !g.proof {
		t.Fatal("a held scope erased One Tap custody")
	}
	if _, err := f.db.Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	got, err := worker.Complete(f.ctx, scope)
	if err != nil || got.State != UserAnonymizationApplied || !got.Acknowledgement.Valid() {
		t.Fatal("the consumer did not acknowledge", err)
	}
	if r := got.Acknowledgement.Record(); r.ConsumerID != "identity/oauth/onetap" || r.CascadeID != scope.CascadeID || r.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the acknowledgement bound another consumer, scope or status")
	}
	for _, flow := range []string{"a-open", "a-erased"} {
		if g := oneTapAnonymizationGrantState(t, f, flow); g.user != nil || !g.erased || g.proof {
			t.Fatal("the user's link grant was not erased and de-attributed", flow, g)
		}
	}
	if g := oneTapAnonymizationGrantState(t, f, "b-open"); g.user == nil || *g.user != "user-b" || g.erased || !g.proof {
		t.Fatal("another user's link grant changed", g)
	}
	if g := oneTapAnonymizationGrantState(t, f, "anonymous"); g.user != nil || g.erased || !g.proof {
		t.Fatal("the anonymous sign-in grant changed", g)
	}
	var erased bool
	if err := f.db.QueryRow(f.ctx, `SELECT secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL FROM onetap_rp.transactions WHERE transaction_id='txn-user-a'`).Scan(&erased); err != nil || !erased {
		t.Fatal("the user's open transaction secrets were not erased", err)
	}
	repeat, err := worker.Complete(f.ctx, scope)
	if err != nil || repeat.State != UserAnonymizationApplied || repeat.Acknowledgement.Record() != got.Acknowledgement.Record() {
		t.Fatal("a repeat did not return the original acknowledgement", err)
	}
	status, err := worker.Status(f.ctx, scope)
	if err != nil || status.Acknowledgement.Record() != got.Acknowledgement.Record() {
		t.Fatal("status did not return the original acknowledgement", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := worker.ReadUserAnonymizeOneTapCompletion(f.ctx, tx, scope)
	_ = tx.Rollback(f.ctx)
	if err != nil || read.Record() != got.Acknowledgement.Record() {
		t.Fatal("the kernel completion source did not read the original acknowledgement", err)
	}
	if _, err := f.db.Exec(f.ctx, `DELETE FROM onetap_rp.onetap_user_anonymize_acknowledgements`); err == nil {
		t.Fatal("the acknowledgement was mutable")
	}
}
