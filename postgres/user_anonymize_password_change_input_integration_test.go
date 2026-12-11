//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordChangeInputNativeCustody(t *testing.T) {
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
	prefix := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 21, ValidationVersion: 22}
	installUnlinkPreparationHistory(t, ctx, pool, prefix)

	// This is the native replacement custody shape from password/postgres.
	// Importing that adapter would create a package cycle. Opaque bytes below
	// exercise the database contract, not password admission or recovery.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete')),
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1)
);`); err != nil {
		t.Fatal("install native password replacement custody shape", err)
	}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizePasswordChangeInputMigrationSource{Base: prefix, Version: 23})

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
	const tenant = "change-input-tenant"
	const user = "change-input-user"
	const cascade = "000000000000000000001A"
	scope := UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizePasswordChangeInputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES('change-input-tenant','change-input-user','suspended',2,2,2,'anonymization-pending'),
 ('change-input-tenant','other-user','suspended',2,2,2,'anonymization-pending'),
 ('other-tenant','change-input-user','suspended',2,2,2,'anonymization-pending');
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('change-input-tenant','change-input-user','current-password',1,'identity/password',2,false);
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('01'||lpad(to_hex(n),30,'0'),'hex'),
 CASE WHEN n=3 THEN 'other-tenant' ELSE 'change-input-tenant' END,
 'identity.password.change',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,7) n
 UNION ALL SELECT decode('02000000000000000000000000000001','hex'),'change-input-tenant',
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
SELECT command_id,tenant_id,purpose,
 CASE WHEN command_id=decode('01000000000000000000000000000005','hex') THEN 'pending'
 WHEN command_id=decode('01000000000000000000000000000006','hex') THEN 'aborted' ELSE 'committed' END,
 1,1,command_id,now(),now(),now(),now(),
 CASE WHEN command_id<>decode('01000000000000000000000000000005','hex') THEN 1 END,
 CASE WHEN command_id=decode('01000000000000000000000000000006','hex') THEN 'denied'
 WHEN command_id<>decode('01000000000000000000000000000005','hex') THEN 'committed' END,
 CASE WHEN command_id<>decode('01000000000000000000000000000005','hex') THEN decode('a0','hex') END,
 CASE WHEN command_id<>decode('01000000000000000000000000000005','hex') THEN now() END,
 CASE WHEN purpose='identity.password.change' THEN decode('a0','hex') END,
 CASE WHEN purpose='identity.password.change' THEN 2 END,
 CASE WHEN purpose='identity.password.change' THEN 1 END,
 CASE WHEN purpose='identity.password.change' THEN 1 END,
 CASE WHEN purpose='identity.password.change' THEN decode(repeat('5a',64),'hex') END FROM claims;
INSERT INTO identity_password.replacements
 (tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
SELECT CASE WHEN n=3 THEN 'other-tenant' ELSE 'change-input-tenant' END,
 decode('01'||lpad(to_hex(n),30,'0'),'hex'),'identity.password.change',
 CASE WHEN n=2 THEN 'other-user' ELSE 'change-input-user' END,'current-password',1,2,decode(repeat('03',32),'hex')
 FROM generate_series(1,7) n WHERE n<>4;
INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 VALUES('password-change-input-fixture',decode(repeat('04',32),'hex'));
INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
SELECT 'password-change-input-fixture',CASE WHEN n=3 THEN 'other-tenant' ELSE 'change-input-tenant' END,
 CASE WHEN n=2 THEN 'other-user' ELSE 'change-input-user' END,'user','POST','identity.password.change',
 decode(lpad(to_hex(n),64,'0'),'hex'),decode('01'||lpad(to_hex(n),30,'0'),'hex'),
 decode(repeat('01',32),'hex'),1,decode('a0','hex'),decode(repeat('06',32),'hex'),decode(repeat('07',64),'hex')
 FROM generate_series(1,7) n;
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
VALUES('change-input-tenant','000000000000000000001A',1,'change-input-user',
 decode('02000000000000000000000000000001','hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$1,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($2::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`,
		pgx.QueryExecModeSimpleProtocol, lifecycleEventID(anonymizeID, 0), manifest); err != nil {
		t.Fatal("populate original native input, output, receipt and anonymization custody", err)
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
		err := q.QueryRow(ctx, `SELECT jsonb_build_object(
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,command_id) FROM identity_password.replacements r),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,user_id,credential_id) FROM identity.credential_references c),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades c),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c),
 'mappings',(SELECT jsonb_agg(CASE WHEN command_id=decode('01000000000000000000000000000001','hex')
 THEN to_jsonb(m)-'request_preparation_ciphertext'-'request_preparation_erased_by' ELSE to_jsonb(m) END
 ORDER BY command_id) FROM identity.request_key_mappings m))::text`).Scan(&value)
		if err != nil {
			t.Fatal("snapshot retained native custody", err)
		}
		return value
	}
	assertInput := func(t *testing.T, q nativeQuerier, erased bool) {
		t.Helper()
		var ciphertext, marker []byte
		if err := q.QueryRow(ctx, `SELECT request_preparation_ciphertext,request_preparation_erased_by
 FROM identity.request_key_mappings WHERE command_id=decode('01000000000000000000000000000001','hex')`).Scan(&ciphertext, &marker); err != nil {
			t.Fatal("read exact original mapping input", err)
		}
		if erased {
			if ciphertext != nil || !bytes.Equal(marker, anonymizeKey) {
				t.Fatal("input disposition did not retain the exact admitted anonymization command marker")
			}
		} else if !bytes.Equal(ciphertext, bytes.Repeat([]byte{7}, 64)) || marker != nil {
			t.Fatal("original request input or its absent disposition marker changed")
		}
	}
	before := snapshot(t, pool.Raw())
	assertInput(t, pool.Raw(), false)

	t.Run("live hold returns before original command lookup", func(t *testing.T) {
		tx := begin(t)
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3
 WHERE tenant_id=$1 AND user_id=$2`, tenant, user); err != nil {
			t.Fatal(err)
		}
		heldBefore := snapshot(t, tx)
		for _, id := range []identity.CommandID{commandID(1), commandID(99)} {
			got, err := StageUserAnonymizePasswordChangeInputErasure(ctx, tx, scope, id, selection)
			if err != nil || got.Status != UserAnonymizePasswordChangeInputHeld {
				t.Fatal("current hold did not prevent original input work", err)
			}
		}
		assertInput(t, tx, false)
		if snapshot(t, tx) != heldBefore {
			t.Fatal("held disposition changed native custody")
		}
	})
	for _, variant := range []struct {
		name       string
		ordinal    byte
		generation uint64
	}{
		{"other subject replacement", 2, 1},
		{"other tenant mapping", 3, 1},
		{"mapping without native replacement", 4, 1},
		{"pending original command", 5, 1},
		{"aborted original command", 6, 1},
		{"alternate cascade generation", 1, 2},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx := begin(t)
			selected := scope
			selected.Generation = variant.generation
			got, err := StageUserAnonymizePasswordChangeInputErasure(ctx, tx, selected, commandID(variant.ordinal), selection)
			if err == nil && got.Status != UserAnonymizePasswordChangeInputAbsent {
				t.Fatal("unrelated or noncommitted original gained an input disposition")
			}
			if err == nil {
				assertInput(t, tx, false)
				if snapshot(t, tx) != before {
					t.Fatal("absent input disposition changed retained custody")
				}
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			assertInput(t, pool.Raw(), false)
			if snapshot(t, pool.Raw()) != before {
				t.Fatal("denied input disposition changed retained custody")
			}
		})
	}
	t.Run("caller rollback preserves original input", func(t *testing.T) {
		tx := begin(t)
		got, err := StageUserAnonymizePasswordChangeInputErasure(ctx, tx, scope, commandID(1), selection)
		if err != nil || got.Status != UserAnonymizePasswordChangeInputStaged {
			t.Fatal("exact native committed original was not staged", err)
		}
		assertInput(t, tx, true)
		if snapshot(t, tx) != before {
			t.Fatal("staging changed output, receipt, correlation, credential or unrelated mapping")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		assertInput(t, pool.Raw(), false)
		if snapshot(t, pool.Raw()) != before {
			t.Fatal("caller rollback retained another native effect")
		}
	})
	t.Run("exact committed erasure and retry preserve all other custody", func(t *testing.T) {
		for range 2 {
			tx := begin(t)
			got, err := StageUserAnonymizePasswordChangeInputErasure(ctx, tx, scope, commandID(1), selection)
			if err != nil || got.Status != UserAnonymizePasswordChangeInputStaged {
				t.Fatal("exact original or its committed marker was not accepted", err)
			}
			assertInput(t, tx, true)
			if snapshot(t, tx) != before {
				t.Fatal("input-only disposition changed output, receipt, correlation, credential or unrelated mapping")
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			assertInput(t, pool.Raw(), true)
			if snapshot(t, pool.Raw()) != before {
				t.Fatal("committed input erasure or retry changed retained native custody")
			}
		}
	})
	t.Run("existing SCIM disposition keeps its original shared guard", func(t *testing.T) {
		tx := begin(t)
		namespace := "scim-" + strings.Repeat("a", 43) + "-managed-patch-v1"
		if _, err := tx.Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES (decode(repeat('11',16),'hex'),$1,'identity.scim.user-patch',decode(repeat('03',32),'hex'),1,decode('a0','hex')),
 (decode(repeat('12',16),'hex'),$1,$3,decode(repeat('03',32),'hex'),1,decode('a0','hex'))
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,CASE WHEN purpose=$3 THEN 'pending' ELSE 'committed' END,1,1,
 command_id,now(),now(),now(),now(),CASE WHEN purpose<>$3 THEN 1 END,
 CASE WHEN purpose<>$3 THEN 'committed' END,CASE WHEN purpose<>$3 THEN decode('a0','hex') END,
 CASE WHEN purpose<>$3 THEN now() END FROM claims;
 INSERT INTO identity.request_key_namespaces(namespace,key_identity) VALUES($2,decode(repeat('04',32),'hex'));
 INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 VALUES($2,$1,'scim-actor','service-account','PATCH','identity.scim.user-patch',decode(repeat('05',32),'hex'),
 decode(repeat('11',16),'hex'),decode(repeat('03',32),'hex'),1,decode('a0','hex'),decode(repeat('06',32),'hex'),decode('07','hex'));`,
			pgx.QueryExecModeSimpleProtocol, tenant, namespace, scimStandalonePreparationDispositionOperationID); err != nil {
			t.Fatal("seed the existing SCIM shared-storage profile", err)
		}
		var exact bool
		if err := tx.QueryRow(ctx, `UPDATE identity.request_key_mappings
 SET request_preparation_ciphertext=NULL,request_preparation_erased_by=decode(repeat('12',16),'hex')
 WHERE command_id=decode(repeat('11',16),'hex') RETURNING request_preparation_ciphertext IS NULL AND
 request_preparation_erased_by=decode(repeat('12',16),'hex') AND request_preparation_identity=decode(repeat('06',32),'hex')`).Scan(&exact); err != nil || !exact {
			t.Fatal("password input migration changed the existing SCIM disposition transition", err)
		}
	})
	t.Run("bounded point work on populated mappings", func(t *testing.T) {
		probeUserAnonymizePasswordChangeInputPlans(t, ctx, pool, scope, selection)
	})
}
