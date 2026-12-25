//go:build integration

package mfapostgres

import (
	"context"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Each row seeds exactly one unerased item of a kind on the subject and
// proves the completion residual sees it. Rows roll back, so kinds are
// independent; foreign and pending controls prove the predicates are exact.
func TestUserAnonymizeMFAResidualOutputsAndInputsPostgres(t *testing.T) {
	ctx, pool, _ := newOAuthSigninFactorStore(t)
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	base := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: accounts, Version: 13}, Version: 14}
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: base, Version: 20}, Version: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 20 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("request key history", step.Name(), err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-b','active',1);
INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('mfa-residual',decode(repeat('04',32),'hex'))`); err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "user-a"}
	type item struct {
		purpose, state string
		output, input  bool
		actor          string
		withoutCommand bool
	}
	seed := func(t *testing.T, tx pgx.Tx, n byte, it item) {
		t.Helper()
		key := make([]byte, 16)
		key[0], key[15] = 0x5a, n
		terminal := it.state != "pending"
		if !it.withoutCommand {
			if _, err := tx.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('a0','hex'))`, key, it.purpose); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 VALUES($1,'tenant-a',$2,$3,1,1,$1,now()+interval '1 minute',now(),now(),now(),
 CASE WHEN $4 THEN 1 END,CASE WHEN $4 THEN CASE WHEN $3='aborted' THEN 'denied' ELSE 'committed' END END,CASE WHEN $4 THEN decode('a0','hex') END,CASE WHEN $4 THEN now() END,
 1,1,CASE WHEN $5 THEN 1 END,CASE WHEN $5 THEN decode(repeat('5f',32),'hex') END)`, key, it.purpose, it.state, terminal, it.output); err != nil {
				t.Fatal("seed command", it, err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext)
 VALUES('mfa-residual','tenant-a',$3,'user','POST',$2,decode(lpad(encode($1,'hex'),64,'0'),'hex'),$1,decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 CASE WHEN $4 THEN decode(repeat('06',32),'hex') END,CASE WHEN $4 THEN decode(repeat('5f',96),'hex') END)`, key, it.purpose, it.actor, it.input); err != nil {
			t.Fatal("seed mapping", it, err)
		}
	}
	remains := func(t *testing.T, items ...item) bool {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		for i, it := range items {
			seed(t, tx, byte(i+1), it)
		}
		got, err := userAnonymizeMFAMaterialRemains(ctx, tx, scope)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if remains(t) {
		t.Fatal("an empty subject reported remaining MFA material")
	}
	for name, it := range map[string]item{
		"OTP send output":                   {purpose: "identity.mfa.otp-send", state: "committed", output: true, actor: "user-a"},
		"OTP verify output":                 {purpose: "identity.mfa.otp-verify", state: "committed", output: true, actor: "user-a"},
		"aborted TOTP enrollment output":    {purpose: "identity.mfa.enable", state: "aborted", output: true, actor: "user-a"},
		"unattached TOTP enrollment output": {purpose: "identity.mfa.enable", state: "pending", output: true, actor: "user-a"},
		"keyed OTP send input":              {purpose: "identity.mfa.otp-send", state: "committed", input: true, actor: "user-a"},
		"keyed security-key options input":  {purpose: "identity.mfa.security-key-register-options", state: "committed", input: true, actor: "user-a"},
	} {
		t.Run(name, func(t *testing.T) {
			if !remains(t, it) {
				t.Fatal("one unerased item did not leave the consumer pending")
			}
			foreign := it
			foreign.actor = "user-b"
			if remains(t, foreign) {
				t.Fatal("another user's item was attributed to this subject")
			}
		})
	}
	// A pending command keeps its input for its retry, so the consumer stays
	// pending until the command turns terminal and the input is erased.
	if !remains(t, item{purpose: "identity.mfa.otp-send", state: "pending", input: true, actor: "user-a"}) {
		t.Fatal("a pending command's sealed input did not leave the consumer pending")
	}
	if remains(t, item{purpose: "identity.mfa.otp-send", state: "aborted", actor: "user-a"}) {
		t.Fatal("the same command, aborted with its input erased, still blocked completion")
	}
	// A key resolved without execution leaves a sealed input with no command.
	if !remains(t, item{purpose: "identity.mfa.otp-send", input: true, actor: "user-a", withoutCommand: true}) {
		t.Fatal("a sealed input without a command row was not counted")
	}
	if remains(t, item{purpose: "identity.mfa.otp-send", state: "committed", actor: "user-a"}) {
		t.Fatal("an erased command and input reported remaining material")
	}
}
