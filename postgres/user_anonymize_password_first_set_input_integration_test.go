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
)

// Storage-level custody only: the original command, its self-user keyed
// mapping with sealed input, and a pending admission. Producer composition is the Reference's.
func passwordFirstSetInputDatabase(t *testing.T) (context.Context, *database.Pool, UserAnonymizeCascadeScope, UserAnonymizeConsumerSelection, map[string]identity.CommandID) {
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
	history, err := (UserAnonymizePasswordFirstSetInputMigrationSource{Version: 32}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install first password input disposition", step.Name(), err)
		}
	}
	scope := UserAnonymizeCascadeScope{TenantID: "first-set", UserID: "first-set-user", CascadeID: "AwMDAwMDAwMDAwMDAwMDAw", Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	commands := map[string]identity.CommandID{}
	for i, name := range []string{"anonymize", "own", "foreign", "aborted", "unprepared"} {
		key := make([]byte, 16)
		key[0], key[15] = 7, byte(i+1)
		commands[name] = identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	}
	raw := func(name string) []byte {
		key, _ := base64.RawURLEncoding.DecodeString(string(commands[name]))
		return key
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('first-set','first-set-user','active',2),('first-set','other-user','active',2);
INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES('first-set',decode(repeat('04',32),'hex'));
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'first-set','identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($2,'first-set','identity.password.set',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($3,'first-set','identity.password.set',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($4,'first-set','identity.password.set',decode(repeat('01',32),'hex'),1,decode('a0','hex')),
 ($5,'first-set','identity.password.set',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,'first-set','identity.user.anonymize','committed',1,1,$1,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now()),
 ($5,'first-set','identity.password.set','committed',1,1,$5,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT c,'first-set','identity.password.set',t,1,1,c,now(),now(),now(),now(),1,CASE WHEN t='aborted' THEN 'conflict' ELSE t END,decode('a0','hex'),now()
 FROM (VALUES($2::bytea,'committed'),($3::bytea,'committed'),($4::bytea,'aborted')) v(c,t);
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext)
 SELECT 'first-set','first-set',a,'user','POST','identity.password.set',decode(lpad(encode(c,'hex'),64,'0'),'hex'),c,decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 decode(repeat('06',32),'hex'),decode(repeat('5f',96),'hex')
 FROM (VALUES($2::bytea,'first-set-user'),($3::bytea,'other-user'),($4::bytea,'first-set-user'),($5::bytea,'first-set-user')) v(c,a);
UPDATE identity.users SET status='suspended',authority_version=2,privacy_epoch=2,privacy_disposition='anonymization-pending'
 WHERE tenant_id='first-set' AND user_id='first-set-user';
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES('first-set',$6,1,'first-set-user',$1,'identity.user.anonymize',
 'identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$7,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT 'first-set',$6,1,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM jsonb_array_elements($8::text::jsonb) WITH ORDINALITY AS m(entry,ordinality);`,
		pgx.QueryExecModeSimpleProtocol, raw("anonymize"), raw("own"), raw("foreign"), raw("aborted"), raw("unprepared"),
		string(scope.CascadeID), lifecycleEventID(commands["anonymize"], 0), manifest); err != nil {
		t.Fatal("populate first password custody and pending admission", err)
	}
	return ctx, pool, scope, selection, commands
}

func TestUserAnonymizePasswordFirstSetInputErasure(t *testing.T) {
	ctx, pool, scope, selection, commands := passwordFirstSetInputDatabase(t)
	stage := func(command identity.CommandID, selected UserAnonymizeCascadeScope, commit bool) (UserAnonymizePasswordFirstSetInputResult, error) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		tx, err := pool.Raw().Begin(call)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := StageUserAnonymizePasswordFirstSetInputErasure(call, tx, selected, command, selection)
		if err == nil && commit {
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
	if got, err := stage(commands["foreign"], scope, true); err != nil || got.Status != UserAnonymizePasswordFirstSetInputAbsent || !retained(commands["foreign"]) {
		t.Fatal("another user's first password input was attributed to this subject", got.Status, err)
	}
	if _, err := stage(commands["aborted"], scope, true); !errors.As(err, new(identity.ConflictError)) || !retained(commands["aborted"]) {
		t.Fatal("an aborted first password input was disposed as committed", err)
	}
	wrong := scope
	wrong.Generation++
	if _, err := stage(commands["own"], wrong, true); err == nil || !retained(commands["own"]) {
		t.Fatal("a foreign generation disposed the input", err)
	}
	for range 2 {
		if got, err := stage(commands["own"], scope, true); err != nil || got.Status != UserAnonymizePasswordFirstSetInputStaged || retained(commands["own"]) {
			t.Fatal("the subject's first password input was not erased exactly once", got.Status, err)
		}
	}
	foreign, _ := base64.RawURLEncoding.DecodeString(string(commands["foreign"]))
	anonymize, _ := base64.RawURLEncoding.DecodeString(string(commands["anonymize"]))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=$2 WHERE command_id=$1`, foreign, anonymize); err == nil {
		t.Fatal("the guard accepted erasure of another user's first password input")
	}
	own, _ := base64.RawURLEncoding.DecodeString(string(commands["own"]))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET request_preparation_erased_by=$2 WHERE command_id=$1`, own, foreign); err == nil {
		t.Fatal("a recorded first password input disposition was mutable")
	}
}
