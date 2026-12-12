//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// This kernel fixture exercises the stored command/claim/plan and retained
// Capability-origin contract, not genuine SMS issuance or live replay readers.
// The password adapter separately owns that public-consumer proof.
func TestUserAnonymizePhoneResetRequestOutputNativeCustody(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18})

	// An isolated projection of Capability's original issuance columns and
	// exact unique keys avoids importing its identity adapter back into kernel.
	// Index names/predicates are its separately installed opt-in prerequisites.
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.capability_identity_one_use (
 tenant_id text COLLATE "C" NOT NULL,purpose text COLLATE "C" NOT NULL,
 replay_key_version bigint NOT NULL,replay_digest bytea NOT NULL,capability_id text COLLATE "C" NOT NULL,
 origin_command_id text COLLATE "C",origin_fingerprint bytea,origin_generation numeric,subject_id text COLLATE "C",
 state text COLLATE "C" NOT NULL DEFAULT 'expired',
 PRIMARY KEY(tenant_id,purpose,replay_key_version,replay_digest),UNIQUE(tenant_id,purpose,capability_id));
CREATE INDEX capability_password_reset_delivery_origins
 ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.password.reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;
CREATE INDEX capability_identity_one_use_phone_password_reset_origin_idx
 ON public.capability_identity_one_use(tenant_id,subject_id,origin_command_id)
 WHERE purpose='identity.phone.password-reset-complete' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;`); err != nil {
		t.Fatal("install isolated retained Capability-origin prerequisites", err)
	}
	for _, source := range []migrations.Source{
		UserAnonymizeSignupOutputMigrationSource{Version: 19, ValidationVersion: 20},
		UserAnonymizePasswordChangeOutputMigrationSource{Version: 21, ValidationVersion: 22},
		UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 23, ValidationVersion: 24},
		UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26},
		UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 27, ValidationVersion: 28},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load original output histories", err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install original output history", step.Name(), err)
			}
		}
	}
	var priorDefinition string
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger
	 WHERE tgrelid='identity.commands'::regclass AND tgname='identity_command_preparation_immutable'`).Scan(&priorDefinition); err != nil {
		t.Fatal(err)
	}
	predicate := func(definition string) string {
		t.Helper()
		whenAt := strings.Index(definition, " WHEN (")
		executeAt := strings.LastIndex(definition, ") EXECUTE FUNCTION ")
		if whenAt < 0 || executeAt <= whenAt {
			t.Fatal("preparation guard has no deparsed predicate")
		}
		return definition[whenAt+7 : executeAt]
	}
	priorPredicate := predicate(priorDefinition)
	history, err := (UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 29, ValidationVersion: 30}).Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("load additive phone reset request output history", err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("append phone reset request output history", step.Name(), err)
		}
	}
	var currentDefinition string
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_triggerdef(oid) FROM pg_trigger
	 WHERE tgrelid='identity.commands'::regclass AND tgname='identity_command_preparation_immutable'`).Scan(&currentDefinition); err != nil {
		t.Fatal("read additive preparation policy", err)
	}
	// PostgreSQL flattens nested ANDs when it reparses the replacement trigger.
	// Evaluate its actual old and new predicates on the same typed row pairs;
	// deparser parentheses are not the optional-history preservation contract.
	currentPredicate := predicate(currentDefinition)
	for _, variant := range []struct {
		purpose, marker string
		before, after   bool
	}{
		{signupOutputPurpose, "signup_output", false, false},
		{passwordChangeOutputPurpose, "password_change_output", false, false},
		{passwordResetCompletionOutputPurpose, "password_reset_output", false, false},
		{phoneResetCompletionOutputPurpose, "password_reset_output", false, false},
		{passwordResetRequestOutputPurpose, "password_reset_request_output", false, false},
		{"identity.phone.password-reset-request", "phone_reset_request_output", true, false},
		{"identity.phone.password-reset-request", "", true, true},
		{"identity.unrelated", "phone_reset_request_output", true, true},
	} {
		var before, after bool
		err := pool.Raw().QueryRow(ctx, `SELECT (`+priorPredicate+`),(`+currentPredicate+`)
 FROM jsonb_populate_record(NULL::identity.commands,jsonb_build_object('purpose',$1::text)) AS old
 CROSS JOIN jsonb_populate_record(NULL::identity.commands,jsonb_build_object('purpose',$1::text)
 || CASE WHEN $2::text='' THEN '{}'::jsonb ELSE jsonb_build_object(
 $2::text||'_erased_cascade_id','000000000000000000001A',$2::text||'_erased_generation',1) END) AS new`,
			variant.purpose, variant.marker).Scan(&before, &after)
		if err != nil || before != variant.before || after != variant.after {
			t.Logf("preceding preparation trigger: %s\nfollowing preparation trigger: %s", priorDefinition, currentDefinition)
			t.Fatalf("preparation policy changed for purpose %s marker %s: before=%t after=%t: %v", variant.purpose, variant.marker, before, after, err)
		}
	}

	_, command, _ := riskReservationFixture(t, &riskReservationProbe{})
	spec, _ := command.Feature()
	_, final := phoneResetRequestPlanFixture(t)
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(spec.Binding, fingerprint, final)
	if err != nil {
		t.Fatal("freeze exact known-user phone reset request final plan", err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	anonymizeKey := []byte{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	anonymizeID := identity.CommandID(base64.RawURLEncoding.EncodeToString(anonymizeKey))
	scope := UserAnonymizeCascadeScope{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, CascadeID: "000000000000000000001A", Generation: 1}
	contracts := testUserAnonymizeContracts()
	selection := UserAnonymizePhoneResetRequestOutputSelection{Contract: contracts[passwordOutputConsumer], RetentionPolicyVersion: 7}
	manifest, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,privacy_disposition)
 VALUES($1,$2,'suspended',2,2,2,'anonymization-pending');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($3,$1,'identity.phone.password-reset-request',$4,1,$5),
 ($6,$1,'identity.user.anonymize',$4,1,decode('a0','hex'));
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
 VALUES($3,$1,'identity.phone.password-reset-request','committed',3,3,$3,now(),now(),now(),now(),
 1,'committed',decode('a0','hex'),now(),$7,2,2,2,decode(repeat('5a',64),'hex')),
 ($6,$1,'identity.user.anonymize','committed',1,1,$6,now(),now(),now(),now(),
 1,'committed',decode('a0','hex'),now(),NULL,NULL,NULL,NULL,NULL);
INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,origin_command_id,origin_fingerprint,origin_generation,subject_id)
 VALUES($1,'identity.phone.password-reset-complete',1,decode(repeat('01',32),'hex'),'issued-a',$8,$4,3,$2);
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 VALUES($1,$9,1,$2,$6,'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,1,2,false,1,7,$10,'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending');
INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinality-1,m.entry->>'consumer_id',
 (m.entry->>'contract_version')::bigint,decode(m.entry->>'contract_fingerprint','hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN jsonb_array_elements($11::text::jsonb) WITH ORDINALITY AS m(entry,ordinality)`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), key, fingerprint[:], claim.safeFields,
		anonymizeKey, wire, string(spec.Binding.CommandID), string(scope.CascadeID), lifecycleEventID(anonymizeID, 0), manifest); err != nil {
		t.Fatal("populate exact original known-user output custody and pending admission", err)
	}
	t.Run("bounded-native-queries", func(t *testing.T) {
		probeUserAnonymizePhoneResetRequestOutputQueries(t, ctx, pool, scope, spec.Binding.CommandID, anonymizeID, selection)
	})
	t.Run("bounded-input-native-queries", func(t *testing.T) {
		probeUserAnonymizePhoneResetRequestInputQueries(t, ctx, pool, scope, anonymizeID, UserAnonymizePhoneResetRequestInputSelection(selection))
	})
	read := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) (string, bool) {
		t.Helper()
		var retained string
		var erased bool
		if err := q.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'phone_reset_request_output_erased_cascade_id','phone_reset_request_output_erased_generation'] ORDER BY purpose) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id) FROM identity.identity_command_id_claims c),
 (SELECT jsonb_agg(to_jsonb(c)) FROM public.capability_identity_one_use c),
 (SELECT jsonb_agg(to_jsonb(u)) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a)) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,
 (SELECT CASE WHEN preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND phone_reset_request_output_erased_cascade_id=$1 AND phone_reset_request_output_erased_generation=1 THEN true
 WHEN preparation_ciphertext=decode(repeat('5a',64),'hex') AND preparation_ciphertext_generation=2
 AND phone_reset_request_output_erased_cascade_id IS NULL AND phone_reset_request_output_erased_generation IS NULL THEN false END
 FROM identity.commands WHERE purpose='identity.phone.password-reset-request')`, string(scope.CascadeID)).Scan(&retained, &erased); err != nil {
			t.Fatal("observe immutable output-adjacent custody", err)
		}
		return retained, erased
	}
	before, erased := read(pool.Raw())
	if erased {
		t.Fatal("original generated output is already disposed")
	}
	stage := func(t *testing.T, tx pgx.Tx, selected UserAnonymizeCascadeScope, id identity.CommandID, want UserAnonymizePhoneResetRequestOutputStatus) {
		t.Helper()
		got, err := StageUserAnonymizePhoneResetRequestOutputErasure(ctx, tx, selected, id, selection)
		if err != nil || got.Status != want {
			t.Fatal("phone request output disposition did not match exact custody", got.Status, err)
		}
	}
	t.Run("current hold preserves exact generated output", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3`); err != nil {
			t.Fatal(err)
		}
		stage(t, tx, scope, spec.Binding.CommandID, UserAnonymizePhoneResetRequestOutputHeld)
		if _, erased := read(tx); erased {
			t.Fatal("hold did not preserve the original output")
		}
	})
	t.Run("foreign admitted scope is denied", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		foreign := scope
		foreign.UserID = "other-user"
		got, err := StageUserAnonymizePhoneResetRequestOutputErasure(ctx, tx, foreign, spec.Binding.CommandID, selection)
		if !errors.As(err, new(identity.ForbiddenError)) || got != (UserAnonymizePhoneResetRequestOutputResult{}) {
			t.Fatal("foreign subject obtained output disposition", err)
		}
		if retained, erased := read(tx); retained != before || erased {
			t.Fatal("denied foreign subject changed original output or retained custody")
		}
	})
	t.Run("absent command and other purpose remain untouched", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		stage(t, tx, scope, anonymizeID, UserAnonymizePhoneResetRequestOutputAbsent)
		stage(t, tx, scope, "AAAAAAAAAAAAAAAAAAAAAQ", UserAnonymizePhoneResetRequestOutputAbsent)
		if retained, erased := read(tx); retained != before || erased {
			t.Fatal("excluded command changed original custody")
		}
	})
	t.Run("rollback retains output and receipt", func(t *testing.T) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		stage(t, tx, scope, spec.Binding.CommandID, UserAnonymizePhoneResetRequestOutputStaged)
		if retained, erased := read(tx); retained != before || !erased {
			t.Fatal("staged output disposal changed retained custody")
		}
	})
	if retained, erased := read(pool.Raw()); retained != before || erased {
		t.Fatal("rolled-back or denied disposal retained an effect")
	}
	t.Run("commit and replay erase only generated output", func(t *testing.T) {
		for range 2 {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rollbackPreparation(tx) }()
			stage(t, tx, scope, spec.Binding.CommandID, UserAnonymizePhoneResetRequestOutputStaged)
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if retained, erased := read(pool.Raw()); retained != before || !erased {
				t.Fatal("output disposal or replay changed original receipt, plan, claim, grant or pending admission")
			}
		}
	})
}
