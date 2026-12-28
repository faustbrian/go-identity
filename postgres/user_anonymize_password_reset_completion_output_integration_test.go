//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordResetCompletionOutputNativeCustody(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18})

	// These are the native password owner's credential and replacement shapes
	// from password/postgres/migrations.go, including phone-reset's purpose
	// expansion. Importing that adapter would create a package cycle. Stored
	// bytes are opaque fixtures, not usable password or replay material.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.credentials (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 version identity.version NOT NULL,
 algorithm text COLLATE "C" NOT NULL CHECK(algorithm IN ('argon2id','bcrypt')),
 encoded_hash text COLLATE "C" NOT NULL CHECK(octet_length(encoded_hash) BETWEEN 1 AND 16384),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id,credential_id) REFERENCES identity.credential_references(tenant_id,user_id,credential_id),
 CHECK(isfinite(created_at) AND created_at>='0001-01-01 00:00:00+00'::timestamptz AND created_at<'10000-01-01 00:00:00+00'::timestamptz),
 CHECK(isfinite(updated_at) AND updated_at>=created_at AND updated_at<'10000-01-01 00:00:00+00'::timestamptz)
);
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete')),
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1)
);`); err != nil {
		t.Fatal("install native password custody", err)
	}
	signupHistory, err := (UserAnonymizeSignupOutputMigrationSource{Version: 19, ValidationVersion: 20}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changeHistory, err := (UserAnonymizePasswordChangeOutputMigrationSource{Version: 21, ValidationVersion: 22}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(signupHistory, changeHistory...) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install original named output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	resetHistory, err := (UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 23, ValidationVersion: 24}).Load(ctx)
	if err != nil || len(resetHistory) != 2 {
		t.Fatal("load reset completion output extension", err)
	}
	for _, step := range resetHistory {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("extend installed signup and change output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	commandID := func(ordinal byte) identity.CommandID {
		t.Helper()
		key := make([]byte, 16)
		key[0], key[15] = 1, ordinal
		id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(key))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	anonymizeKey := make([]byte, 16)
	anonymizeKey[0], anonymizeKey[15] = 2, 1
	anonymizeID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(anonymizeKey))
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "reset-output-tenant"
	const user = "reset-output-user"
	const cascade = "000000000000000000001A"
	scope := UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizePasswordResetCompletionOutputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES('reset-output-tenant','reset-output-user','suspended',2,2,2,'anonymization-pending'),
 ('reset-output-tenant','other-user','suspended',2,2,2,'anonymization-pending'),
 ('other-tenant','reset-output-user','suspended',2,2,2,'anonymization-pending');
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('reset-output-tenant','reset-output-user','current-password',1,'identity/password',9,false);
INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash)
 VALUES('reset-output-tenant','reset-output-user','current-password',9,'argon2id','opaque-native-fixture-not-a-password');
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('01'||lpad(to_hex(n),30,'0'),'hex'),
 CASE WHEN n=3 THEN 'other-tenant' ELSE 'reset-output-tenant' END,
 CASE WHEN n=4 THEN 'identity.phone.password-reset-complete'
 WHEN n=5 THEN 'identity.password.change' ELSE 'identity.password.reset-complete' END,
 decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,9) n
 UNION ALL SELECT decode('02000000000000000000000000000001','hex'),'reset-output-tenant',
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
SELECT command_id,tenant_id,purpose,
 CASE WHEN command_id=decode('01000000000000000000000000000006','hex') THEN 'pending'
 WHEN command_id=decode('01000000000000000000000000000007','hex') THEN 'aborted' ELSE 'committed' END,
 3,3,command_id,now(),now(),now(),now(),
 CASE WHEN command_id<>decode('01000000000000000000000000000006','hex') THEN 1 END,
 CASE WHEN command_id=decode('01000000000000000000000000000007','hex') THEN 'denied'
 WHEN command_id<>decode('01000000000000000000000000000006','hex') THEN 'committed' END,
 CASE WHEN command_id<>decode('01000000000000000000000000000006','hex') THEN decode('a0','hex') END,
 CASE WHEN command_id<>decode('01000000000000000000000000000006','hex') THEN now() END,
 CASE WHEN purpose<>'identity.user.anonymize' THEN decode('a0','hex') END,
 CASE WHEN purpose<>'identity.user.anonymize' THEN 2 END,
 CASE WHEN purpose<>'identity.user.anonymize' THEN 2 END,
 CASE WHEN purpose<>'identity.user.anonymize' THEN 2 END,
 CASE WHEN purpose<>'identity.user.anonymize' THEN decode(repeat('5a',64),'hex') END FROM claims;
INSERT INTO identity_password.replacements
 (tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
SELECT tenant_id,command_id,purpose,
 CASE WHEN command_id=decode('01000000000000000000000000000002','hex') THEN 'other-user' ELSE 'reset-output-user' END,
 'historical-password',1,2,decode(repeat('03',32),'hex') FROM identity.commands
 WHERE purpose<>'identity.user.anonymize' AND command_id<>decode('01000000000000000000000000000008','hex');
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
VALUES('reset-output-tenant','000000000000000000001A',1,'reset-output-user',
 decode('02000000000000000000000000000001','hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$1,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($2::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`,
		pgx.QueryExecModeSimpleProtocol, lifecycleEventID(anonymizeID, 0), manifest); err != nil {
		t.Fatal("populate original reset output, terminal receipts and current native custody", err)
	}

	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	type nativeQuerier interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	snapshot := func(t *testing.T, q nativeQuerier) string {
		t.Helper()
		var value string
		if err := q.QueryRow(ctx, `SELECT jsonb_build_object(
 'commands',(SELECT jsonb_agg(CASE WHEN command_id=decode('01000000000000000000000000000001','hex')
 THEN to_jsonb(c)-'preparation_ciphertext'-'preparation_ciphertext_generation'
 -'password_reset_output_erased_cascade_id'-'password_reset_output_erased_generation' ELSE to_jsonb(c) END
 ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,command_id) FROM identity_password.replacements r),
 'passwords',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,user_id) FROM identity_password.credentials p),
 'references',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,user_id,credential_id) FROM identity.credential_references r),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c))::text`).Scan(&value); err != nil {
			t.Fatal("snapshot retained native custody", err)
		}
		return value
	}
	assertOutput := func(t *testing.T, q nativeQuerier, erased bool) {
		t.Helper()
		var ciphertext []byte
		var outputGeneration, marker, markerGeneration *string
		var profile int16
		var generation, started string
		var finalPlan []byte
		if err := q.QueryRow(ctx, `SELECT preparation_ciphertext,preparation_ciphertext_generation::text,
 password_reset_output_erased_cascade_id,password_reset_output_erased_generation::text,
 preparation_profile,generation::text,preparation_started_generation::text,command_plan
 FROM identity.commands WHERE tenant_id=$1 AND command_id=decode('01000000000000000000000000000001','hex')`, tenant).
			Scan(&ciphertext, &outputGeneration, &marker, &markerGeneration, &profile, &generation, &started, &finalPlan); err != nil {
			t.Fatal("read exact original reset completion output", err)
		}
		if profile != 2 || generation != "3" || started != "2" || !bytes.Equal(finalPlan, []byte{0xa0}) {
			t.Fatal("output disposition changed original generation, profile or final plan")
		}
		if erased {
			if ciphertext != nil || outputGeneration != nil || marker == nil || *marker != cascade || markerGeneration == nil || *markerGeneration != "1" {
				t.Fatal("reset output erasure did not retain the exact admitted cascade marker")
			}
		} else if !bytes.Equal(ciphertext, bytes.Repeat([]byte{0x5a}, 64)) || outputGeneration == nil || *outputGeneration != "2" || marker != nil || markerGeneration != nil {
			t.Fatal("original reset output or absent disposition marker changed")
		}
	}
	before := snapshot(t, pool.Raw())
	assertOutput(t, pool.Raw(), false)

	t.Run("current hold preserves even an exact original output", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
			t.Fatal(err)
		}
		heldBefore := snapshot(t, tx)
		for _, id := range []identity.CommandID{commandID(1), commandID(99)} {
			got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, id, selection)
			if err != nil || got.Status != UserAnonymizePasswordResetCompletionOutputHeld {
				t.Fatal("current hold did not prevent original output work", err)
			}
		}
		assertOutput(t, tx, false)
		if snapshot(t, tx) != heldBefore {
			t.Fatal("held output work changed native custody")
		}
	})
	for _, variant := range []struct {
		name     string
		ordinal  byte
		conflict bool
	}{
		{"other subject", 2, false},
		{"other tenant", 3, false},
		{"phone reset completion", 4, false},
		{"password change", 5, false},
		{"pending original", 6, true},
		{"aborted original", 7, true},
		{"missing native replacement", 8, false},
		{"missing original command", 99, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx := begin(t)
			got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, commandID(variant.ordinal), selection)
			if variant.conflict {
				if !errors.As(err, new(identity.ConflictError)) || got != (UserAnonymizePasswordResetCompletionOutputResult{}) {
					t.Fatal("noncommitted original was not rejected", err)
				}
			} else if err != nil || got.Status != UserAnonymizePasswordResetCompletionOutputAbsent {
				t.Fatal("unrelated original gained a reset output disposition", err)
			}
			if err == nil {
				assertOutput(t, tx, false)
				if snapshot(t, tx) != before {
					t.Fatal("absent output work changed native custody")
				}
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			assertOutput(t, pool.Raw(), false)
			if snapshot(t, pool.Raw()) != before {
				t.Fatal("excluded output work retained another effect")
			}
		})
	}
	t.Run("caller rollback preserves the exact original output", func(t *testing.T) {
		tx := begin(t)
		got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, commandID(1), selection)
		if err != nil || got.Status != UserAnonymizePasswordResetCompletionOutputStaged {
			t.Fatal("exact committed email reset output was not staged", err)
		}
		assertOutput(t, tx, true)
		if snapshot(t, tx) != before {
			t.Fatal("staging changed receipts, native history, current credentials or pending cascade")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		assertOutput(t, pool.Raw(), false)
		if snapshot(t, pool.Raw()) != before {
			t.Fatal("rollback retained another native effect")
		}
	})
	t.Run("commit and exact replay change only selected output custody", func(t *testing.T) {
		for range 2 {
			tx := begin(t)
			got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, commandID(1), selection)
			if err != nil || got.Status != UserAnonymizePasswordResetCompletionOutputStaged {
				t.Fatal("exact original or its committed marker was not accepted", err)
			}
			assertOutput(t, tx, true)
			if snapshot(t, tx) != before {
				t.Fatal("output-only work changed receipts, native history, current credentials or pending cascade")
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			assertOutput(t, pool.Raw(), true)
			if snapshot(t, pool.Raw()) != before {
				t.Fatal("committed output erasure or exact replay changed retained custody")
			}
		}
	})
	t.Run("bounded point query and guarded update on a separate intact reset", func(t *testing.T) {
		probeUserAnonymizeResetCompletionOutputPlans(t, ctx, pool, scope, commandID(9), selection, resetCompletionOutputPlanProfile{
			purpose: passwordResetCompletionOutputPurpose, lockSQL: lockUserAnonymizePasswordResetCompletionOutputSQL,
			eraseSQL: eraseUserAnonymizePasswordResetCompletionOutputSQL, fixtureKeyPrefix: 3,
		})
	})
	t.Run("phone completion preserves other profiles and exact terminal history", func(t *testing.T) {
		proveUserAnonymizePhoneResetCompletionOutput(t, ctx, pool, scope, selection, commandID(4), commandID(9))
	})
	t.Run("a completion that retained its declaration is erasable after the declaration step", func(t *testing.T) {
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("declaration retention was ready before its history", err)
		}
		counter, err := (CounterPreparationMigrationSource{Base: MigrationSource{}, Version: 30}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		declaration, err := (UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 31, ValidationVersion: 32}).Load(ctx)
		if err != nil || len(declaration) != 2 {
			t.Fatal("load reset completion declaration step", err)
		}
		for _, step := range append(counter[len(counter)-1:], declaration...) {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install reset completion declaration history", step.Name(), err)
			}
		}
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); err != nil {
			t.Fatal("installed declaration retention was not ready", err)
		}
		// A second copy over an already widened guard changes nothing.
		for _, step := range declaration {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("an idempotent declaration copy refused", step.Name(), err)
			}
		}
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); err != nil {
			t.Fatal("an idempotent declaration copy lost retention", err)
		}
		// The composing phone step selected after the widening keeps it, so
		// the declaration stays retained whatever order the two arrive in.
		phone, err := (UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, phone[0].UpSQL()); err != nil {
			t.Fatal("rerun a later reset output step", err)
		}
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); err != nil {
			t.Fatal("the composing phone step narrowed a widened guard", err)
		}
		// A database that ran the original whole-replace phone step after the
		// widening holds the profile-2 guard until the declaration copy
		// ordered after it widens it again.
		legacy, err := UserAnonymizePasswordOutputLegacyLedger(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, legacy[6].UpSQL()); err != nil {
			t.Fatal("rerun the legacy phone step", err)
		}
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("a reinstalled profile-2 guard still read as retained", err)
		}
		recovery, err := (UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 33, ValidationVersion: 34}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range recovery {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("widen after the later reset output step", step.Name(), err)
			}
		}
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); err != nil {
			t.Fatal("the later declaration copy did not restore retention", err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode('0100000000000000000000000000000a','hex'),'reset-output-tenant','identity.password.reset-complete',decode(repeat('01',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES(decode('0100000000000000000000000000000a','hex'),'reset-output-tenant','identity.password.reset-complete','committed',3,3,
 decode('0100000000000000000000000000000a','hex'),now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),decode('a0','hex'),4,2,2,
 decode(repeat('5a',64),'hex'),decode('a0','hex'));
INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 VALUES('reset-output-tenant',decode('0100000000000000000000000000000a','hex'),'identity.password.reset-complete','reset-output-user','historical-password',1,2,decode(repeat('03',32),'hex'))`); err != nil {
			t.Fatal("populate a retained-declaration reset completion", err)
		}
		tx := begin(t)
		got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, commandID(10), selection)
		if err != nil || got.Status != UserAnonymizePasswordResetCompletionOutputStaged {
			t.Fatal("a retained-declaration completion's output was not erasable", err)
		}
		var erased bool
		var profile int16
		if err := tx.QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_declaration IS NOT NULL,preparation_profile
 FROM identity.commands WHERE command_id=decode('0100000000000000000000000000000a','hex')`).Scan(&erased, &profile); err != nil || !erased || profile != 4 {
			t.Fatal("the erasure changed more than the output", erased, profile, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		// With a profile-4 output erased, the composing phone step keeps the
		// widened shape, so its validation holds without any further copy.
		if _, err := pool.Raw().Exec(ctx, phone[0].UpSQL()); err != nil {
			t.Fatal("rerun the later reset output expansion", err)
		}
		kept := begin(t)
		if _, err := kept.Exec(ctx, phone[1].UpSQL()); err != nil {
			t.Fatal("the composing phone step narrowed the shape under an erased profile-4 output", err)
		}
		_ = kept.Rollback(ctx)
		// The original whole-replace phone step reinstalls the profile-2
		// shape, which validates only once a copy widened it in between.
		if _, err := pool.Raw().Exec(ctx, legacy[6].UpSQL()); err != nil {
			t.Fatal("rerun the legacy reset output expansion", err)
		}
		probe := begin(t)
		if _, err := probe.Exec(ctx, phone[1].UpSQL()); err == nil {
			t.Fatal("the profile-2 shape validated over an erased profile-4 output")
		}
		_ = probe.Rollback(ctx)
		final, err := (UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 35, ValidationVersion: 36}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range []string{final[0].UpSQL(), phone[1].UpSQL(), final[1].UpSQL()} {
			if _, err := pool.Raw().Exec(ctx, step); err != nil {
				t.Fatal("widen between the later expansion and its validation", err)
			}
		}
		if err := RequireResetCompletionDeclarationRetention(ctx, pool); err != nil {
			t.Fatal("the interleaved copy did not leave retention ready", err)
		}
	})
}
