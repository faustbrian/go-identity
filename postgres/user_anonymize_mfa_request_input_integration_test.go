//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Storage-level custody only: the original command, its self-user keyed
// mapping with sealed input, and a pending admission. Producer composition is the Reference's.
func mfaRequestInputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, UserAnonymizeConsumerSelection, map[string]identity.CommandID) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 19}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 20}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 21, ValidationVersion: 22}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 23})
	// The password mfa-input guard is installed first, so the MFA guard
	// extends a sibling-split predicate as it would in a real rollout.
	for _, source := range []interface {
		Load(context.Context) ([]migrations.Migration, error)
	}{UserAnonymizePasswordFirstSetInputMigrationSource{Version: 32}, UserAnonymizeMFARequestInputMigrationSource{Version: 33, ValidationVersion: 34},
		UserAnonymizeMFARetiredRequestInputMigrationSource{Version: 35}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install request input disposition", step.Name(), err)
			}
		}
	}
	scope := UserAnonymizeCascadeScope{TenantID: "mfa-input", UserID: "mfa-input-user", CascadeID: "AwMDAwMDAwMDAwMDAwMDAw", Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizeConsumerSelection{ID: anonymizeFactorOwner, Contract: contracts[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	commands := map[string]identity.CommandID{}
	for i, name := range []string{"anonymize", "own", "foreign", "aborted", "pending"} {
		key := make([]byte, 16)
		key[0], key[15] = 7, byte(i+1)
		commands[name] = identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	}
	raw := func(name string) []byte {
		key, _ := base64.RawURLEncoding.DecodeString(string(commands[name]))
		return key
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('mfa-input','mfa-input-user','active',2),('mfa-input','other-user','active',2);
INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('mfa-input',decode(repeat('04',32),'hex'));
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'mfa-input','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($2,'mfa-input','identity.mfa.otp-send',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($3,'mfa-input','identity.mfa.otp-send',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($4,'mfa-input','identity.mfa.otp-send',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($5,'mfa-input','identity.mfa.otp-send',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,'mfa-input','identity.user.anonymize','committed',1,1,$1,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at)
 VALUES($5,'mfa-input','identity.mfa.otp-send','pending',1,1,$5,now()+interval '1 minute',now(),now(),now());
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT c,'mfa-input','identity.mfa.otp-send',t,1,1,c,now(),now(),now(),now(),1,CASE WHEN t='aborted' THEN 'conflict' ELSE t END,decode('a0','hex'),now()
 FROM (VALUES($2::bytea,'committed'),($3::bytea,'committed'),($4::bytea,'aborted')) v(c,t);
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext)
 SELECT 'mfa-input','mfa-input',a,'user','POST','identity.mfa.otp-send',decode(lpad(encode(c,'hex'),64,'0'),'hex'),c,decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 decode(repeat('06',32),'hex'),decode(repeat('5f',96),'hex')
 FROM (VALUES($2::bytea,'mfa-input-user'),($3::bytea,'other-user'),($4::bytea,'mfa-input-user'),($5::bytea,'mfa-input-user')) v(c,a);
UPDATE identity.users SET status='suspended',authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id='mfa-input' AND user_id='mfa-input-user';
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('mfa-input',$6,1,'mfa-input-user',$1,'identity.user.anonymize',
 'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$7,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT 'mfa-input',$6,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($8::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);`,
		pgx.QueryExecModeSimpleProtocol, raw("anonymize"), raw("own"), raw("foreign"), raw("aborted"), raw("pending"),
		string(scope.CascadeID), lifecycleEventID(commands["anonymize"], 0), manifest); err != nil {
		t.Fatal("populate first password custody and pending admission", err)
	}
	// Keys resolved without execution: a sealed mapping with no claim and no
	// command, for the subject and for another user.
	for i, orphan := range []struct{ name, actor string }{{"orphan", "mfa-input-user"}, {"foreign-orphan", "other-user"}, {"expired", "mfa-input-user"}} {
		key := make([]byte, 16)
		key[0], key[15] = 9, byte(i+1)
		commands[orphan.name] = identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext)
 VALUES('mfa-input','mfa-input',$2,'user','POST','identity.mfa.otp-send',decode(lpad(encode($1,'hex'),64,'0'),'hex'),$1,decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 decode(repeat('06',32),'hex'),decode(repeat('5f',96),'hex'))`, key, orphan.actor); err != nil {
			t.Fatal("seed orphan mapping", err)
		}
		if orphan.name == "expired" {
			// Another owner, as request-key expiry does, retired the ID and
			// left the sealed input in place.
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, key); err != nil {
				t.Fatal("seed a foreign retirement", err)
			}
		}
	}
	return ctx, pool, scope, selection, commands
}

func TestUserAnonymizeMFAUnclaimedInputRetirement(t *testing.T) {
	ctx, pool, scope, selection, commands := mfaRequestInputDatabase(t)
	const route = "identity.mfa.otp-send"
	retire := func(command identity.CommandID) (UserAnonymizeMFARequestInputResult, error) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := pool.Raw().Begin(call)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := StageUserAnonymizeMFAUnclaimedInputRetirement(call, tx, scope, route, command, selection)
		if err == nil {
			err = tx.Commit(call)
		}
		return got, err
	}
	raw := func(name string) []byte {
		key, _ := base64.RawURLEncoding.DecodeString(string(commands[name]))
		return key
	}
	retained := func(name string) bool {
		t.Helper()
		var present bool
		if err := pool.Raw().QueryRow(ctx, `SELECT request_preparation_ciphertext IS NOT NULL FROM identity.request_key_mappings WHERE command_id=$1`, raw(name)).Scan(&present); err != nil {
			t.Fatal(err)
		}
		return present
	}
	claims := func(name string) int {
		t.Helper()
		var n int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1`, raw(name)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := retire(commands["foreign-orphan"]); !errors.As(err, new(identity.ConflictError)) || !retained("foreign-orphan") || claims("foreign-orphan") != 0 {
		t.Fatal("another user's unclaimed input was retired or left a claim", err)
	}
	if _, err := retire(commands["own"]); !errors.As(err, new(identity.ConflictError)) || !retained("own") {
		t.Fatal("a claimed command's input was retired as unclaimed", err)
	}
	for range 2 {
		if got, err := retire(commands["orphan"]); err != nil || got.Status != UserAnonymizeMFARequestInputStaged || retained("orphan") || claims("orphan") != 1 {
			t.Fatal("the subject's unclaimed input was not retired and erased exactly once", got.Status, err)
		}
	}
	// The retired command ID can never start: execution's claim collides and
	// no command row can reference the refusal.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'mfa-input','identity.mfa.otp-send',decode(repeat('01',32),'hex'),1,decode('a0','hex'))`, raw("orphan")); err == nil {
		t.Fatal("a retired command ID was claimed again")
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'mfa-input','identity.mfa.otp-send')`, raw("orphan")); err == nil {
		t.Fatal("a command started under a retired command ID")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.identity_command_id_claims SET mfa_preparation_retired_by=NULL WHERE command_id=$1`, raw("orphan")); err == nil {
		t.Fatal("a retirement was reversible")
	}
	// A command ID another owner retired keeps that refusal; only its input
	// is erased, exactly once.
	foreignMarker := raw("foreign-orphan")
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2 WHERE command_id=$1`, raw("expired"), foreignMarker); err == nil {
		t.Fatal("the guard erased a retired input without the admitted cascade")
	}
	for range 2 {
		if got, err := retire(commands["expired"]); err != nil || got.Status != UserAnonymizeMFARequestInputStaged || retained("expired") || claims("expired") != 1 {
			t.Fatal("an input whose ID another owner retired was not erased exactly once", got.Status, err)
		}
	}
	var marked bool
	if err := pool.Raw().QueryRow(ctx, `SELECT mfa_preparation_retired_by IS NOT NULL FROM identity.identity_command_id_claims WHERE command_id=$1`, raw("expired")).Scan(&marked); err != nil || marked {
		t.Fatal("erasure rewrote another owner's retirement", err)
	}
	// A retirement without its same-transaction erasure is refused at commit.
	anonymize := raw("anonymize")
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired,mfa_preparation_retired_by) VALUES($1,true,$2)`, raw("foreign-orphan"), anonymize); err == nil {
		t.Fatal("a bare retirement committed without erasing its input")
	}
}

func TestUserAnonymizeMFARequestInputErasure(t *testing.T) {
	ctx, pool, scope, selection, commands := mfaRequestInputDatabase(t)
	const route = "identity.mfa.otp-send"
	stage := func(command identity.CommandID, selected UserAnonymizeCascadeScope) (UserAnonymizeMFARequestInputResult, error) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := pool.Raw().Begin(call)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := StageUserAnonymizeMFARequestInputErasure(call, tx, selected, route, command, selection)
		if err == nil {
			err = tx.Commit(call)
		}
		return got, err
	}
	retained := func(command identity.CommandID) bool {
		t.Helper()
		key, _ := base64.RawURLEncoding.DecodeString(string(command))
		var present bool
		if err := pool.Raw().QueryRow(ctx, `SELECT request_preparation_ciphertext IS NOT NULL FROM identity.request_key_mappings WHERE command_id=$1`, key).Scan(&present); err != nil {
			t.Fatal(err)
		}
		return present
	}
	if got, err := stage(commands["foreign"], scope); err != nil || got.Status != UserAnonymizeMFARequestInputAbsent || !retained(commands["foreign"]) {
		t.Fatal("another user's MFA input was attributed to this subject", got.Status, err)
	}
	if _, err := stage(commands["pending"], scope); !errors.As(err, new(identity.ConflictError)) || !retained(commands["pending"]) {
		t.Fatal("a pending command's input was erased before its retry could finish", err)
	}
	wrong := scope
	wrong.Generation++
	if _, err := stage(commands["own"], wrong); err == nil || !retained(commands["own"]) {
		t.Fatal("a foreign generation disposed the input", err)
	}
	for _, name := range []string{"own", "aborted"} {
		for range 2 {
			if got, err := stage(commands[name], scope); err != nil || got.Status != UserAnonymizeMFARequestInputStaged || retained(commands[name]) {
				t.Fatal("the subject's terminal MFA input was not erased exactly once", name, got.Status, err)
			}
		}
	}
	foreign, _ := base64.RawURLEncoding.DecodeString(string(commands["foreign"]))
	anonymize, _ := base64.RawURLEncoding.DecodeString(string(commands["anonymize"]))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2 WHERE command_id=$1`, foreign, anonymize); err == nil {
		t.Fatal("the guard accepted erasure of another user's MFA input")
	}
	own, _ := base64.RawURLEncoding.DecodeString(string(commands["own"]))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET request_preparation_erased_by=$2 WHERE command_id=$1`, own, foreign); err == nil {
		t.Fatal("a recorded MFA input disposition was mutable")
	}
}
