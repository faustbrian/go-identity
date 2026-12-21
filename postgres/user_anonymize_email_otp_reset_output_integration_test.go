//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

// This is an actual storage/admission/erasure proof over selected original
// archival custody, not execution of a reset while its native gates are closed.
func TestEmailOTPResetOutputErasurePostgres(t *testing.T) {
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
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete','identity.admin.user-password-set','identity.otp.password-reset')),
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

	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.capability_identity_one_use (
 tenant_id text COLLATE "C" NOT NULL,purpose text COLLATE "C" NOT NULL,
 replay_key_version bigint NOT NULL,replay_digest bytea NOT NULL,capability_id text COLLATE "C" NOT NULL,
 origin_command_id text COLLATE "C",origin_fingerprint bytea,origin_generation numeric,subject_id text COLLATE "C",
 state text COLLATE "C" NOT NULL DEFAULT 'expired',
 PRIMARY KEY(tenant_id,purpose,replay_key_version,replay_digest),UNIQUE(tenant_id,purpose,capability_id));
CREATE INDEX capability_password_reset_delivery_origins ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.password.reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;
CREATE INDEX capability_email_otp_reset_origins ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.otp.password-reset' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;`); err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{
		UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26},
		UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 27, ValidationVersion: 28},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(step.Name(), err)
			}
		}
	}
	binding, _, selectedPlan := otpResetRequestIssuanceFixture(t)
	oldBinding, _, ordinaryPlan := resetIssuanceFixture(t)
	binding.ActorKind, binding.ActorID = authorization.SubjectServiceAccount, "synthetic-reset-service"
	oldBinding.ActorKind, oldBinding.ActorID = authorization.SubjectServiceAccount, "synthetic-reset-service"
	oldBinding.CommandID, _ = identity.NewCommandID()
	oldBinding.CorrelationID = string(oldBinding.CommandID)
	ownerID, _ := identity.NewCommandID()
	ownerKey, _ := base64.RawURLEncoding.DecodeString(string(ownerID))
	scope := UserAnonymizeCascadeScope{TenantID: binding.TenantID, UserID: selectedPlan.CapabilityIssuance.ResetRecipientUserID, CascadeID: "000000000000000000001A", Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizePasswordResetCompletionOutputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES($1,$2,'suspended',2,2,2,'anonymization-pending');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($3,$1,'identity.user.anonymize',decode(repeat('11',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($3,$1,'identity.user.anonymize','committed',1,1,$3,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now());
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 VALUES($1,$4,1,$2,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$5,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',(m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c CROSS JOIN jsonb_array_elements($6::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), ownerKey, string(scope.CascadeID), lifecycleEventID(ownerID, 0), manifest); err != nil {
		t.Fatal("original admitted cleanup fixture", err)
	}
	keys, err := keyring.New(map[string][]byte{"selected-output": bytes.Repeat([]byte{0x41}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{"profile": "selected-output-storage-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: []byte("synthetic original generated output"), KeyReference: "selected-output", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ciphertext)
	var selectedCompletion, ordinaryCompletion identity.CommandID
	insert := func(b identity.CommandBinding, plan CommandPlan, request bool) {
		t.Helper()
		key, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
		fingerprint := [32]byte{0x11}
		kind := audit.ActorService
		if b.ActorKind == authorization.SubjectUser {
			kind = audit.ActorHuman
		}
		plan.Audits[0].BindingDigest = securityAuditScopeDigest(b, &plan.Feature.Operation, plan.SubjectType, b.RecordID, kind, "identity-feature-audit-binding-v1")
		wire, err := encodeFeaturePlan(b, fingerprint, plan)
		if err != nil {
			t.Fatal("freeze original selected/ordinary declaration", err)
		}
		defer clear(wire)
		if _, err := decodeFeaturePlan(b, fingerprint, wire); err != nil {
			t.Fatal("original declaration cannot be recovered", err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 VALUES($1,$2,$3,'committed',3,3,$1,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),$6,2,2,2,$7)`,
			pgx.QueryExecModeSimpleProtocol, key, string(scope.TenantID), b.OperationID, fingerprint[:], commandSafeFields(b, &plan.Feature.Operation), wire, ciphertext); err != nil {
			t.Fatal("retain original encrypted output", err)
		}
		if request {
			grant := plan.CapabilityIssuance.Grants[0]
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,origin_command_id,origin_fingerprint,origin_generation,subject_id)
 VALUES($1,$2,1,$3,$4,$5,$6,3,$7)`, string(scope.TenantID), string(grant.Purpose), fingerprint[:], grant.CapabilityID, string(b.CommandID), fingerprint[:], string(scope.UserID)); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest) VALUES($1,$2,$3,$4,'historical-password',1,2,decode(repeat('03',32),'hex'))`, string(scope.TenantID), key, b.OperationID, string(scope.UserID)); err != nil {
				t.Fatal(err)
			}
		}
	}
	insert(binding, selectedPlan, true)
	insert(oldBinding, ordinaryPlan, true)
	for _, selected := range []bool{true, false} {
		spec, plan := emailOTPResetPlanFixture(t)
		if !selected {
			command, ordinary, _ := resetPlanFixture(t)
			spec, _ = command.PasswordResetFeature()
			plan = ordinary
		}
		spec.Binding.CommandID, _ = identity.NewCommandID()
		spec.Binding.CorrelationID = string(spec.Binding.CommandID)
		spec.Binding.TenantID = scope.TenantID
		spec.Binding.UserID = scope.UserID
		if selected {
			selectedCompletion = spec.Binding.CommandID
		} else {
			ordinaryCompletion = spec.Binding.CommandID
		}
		insert(spec.Binding, plan, false)
	}
	snapshot := func() string {
		t.Helper()
		var result string
		err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_reset_output_erased_cascade_id','password_reset_output_erased_generation','password_reset_request_output_erased_cascade_id','password_reset_request_output_erased_generation'] ORDER BY purpose,command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose) FROM public.capability_identity_one_use c),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity_password.replacements r),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text`).Scan(&result)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := snapshot()
	stageSelected := func(tx pgx.Tx) error {
		result, err := StageUserAnonymizeEmailOTPResetRequestOutputErasure(ctx, tx, scope, binding.CommandID, UserAnonymizePasswordResetRequestOutputSelection(selection))
		if err != nil {
			return err
		}
		if result.Status != UserAnonymizePasswordResetRequestOutputStaged {
			t.Fatal("selected request output was not staged")
		}
		completed, err := StageUserAnonymizeEmailOTPResetCompletionOutputErasure(ctx, tx, scope, selectedCompletion, selection)
		if err != nil {
			return err
		}
		if completed.Status != UserAnonymizePasswordResetCompletionOutputStaged {
			t.Fatal("selected completion output was not staged")
		}
		return nil
	}
	old, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldErr := stageSelected(old)
	_ = old.Rollback(ctx)
	// The native boundary deliberately sanitizes PostgreSQL guard failures.
	var guarded identity.UnavailableError
	if !errors.As(oldErr, &guarded) || snapshot() != before {
		t.Fatal("old schema did not deny selected output disposition", oldErr)
	}
	steps, err := (UserAnonymizeEmailOTPResetOutputMigrationSource{Version: 29, ValidationVersion: 30}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("selected output suffix", step.Name(), err)
		}
	}
	probeUserAnonymizeResetCompletionOutputPlans(t, ctx, pool, scope, selectedCompletion, selection, resetCompletionOutputPlanProfile{
		purpose: emailOTPResetCompletionOutputPurpose, lockSQL: lockUserAnonymizeEmailOTPResetCompletionOutputSQL,
		eraseSQL: eraseUserAnonymizeEmailOTPResetCompletionOutputSQL, fixtureKeyPrefix: 0xf3,
	})
	probeEmailOTPResetRequestOutputQueries(t, ctx, pool, scope, binding.CommandID, selection)
	before = snapshot()
	for range 2 {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stageSelected(tx); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("selected authorized output erasure", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if snapshot() != before {
		t.Fatal("output erasure changed original journal/receipt, grants, replacement evidence or admission")
	}
	var unavailable, preserved int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE purpose IN ('identity.otp.send','identity.otp.password-reset') AND preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL),
 count(*) FILTER(WHERE purpose IN ('identity.password.reset-request','identity.password.reset-complete') AND preparation_ciphertext=$1 AND preparation_ciphertext_generation=2)
 FROM identity.commands`, ciphertext).Scan(&unavailable, &preserved); err != nil || unavailable != 2 || preserved != 2 {
		t.Fatal("selected ciphertext remained available or ordinary output changed", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if got, err := StageUserAnonymizePasswordResetRequestOutputErasure(ctx, tx, scope, oldBinding.CommandID, UserAnonymizePasswordResetRequestOutputSelection(selection)); err != nil || got.Status != UserAnonymizePasswordResetRequestOutputStaged {
		t.Fatal("ordinary request erasure regressed", err)
	}
	if got, err := StageUserAnonymizePasswordResetCompletionOutputErasure(ctx, tx, scope, ordinaryCompletion, selection); err != nil || got.Status != UserAnonymizePasswordResetCompletionOutputStaged {
		t.Fatal("ordinary completion erasure regressed", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
