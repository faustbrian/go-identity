//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const phoneResetModernInputRetirementProfile nativePhoneResetProfile = phoneResetHistoricalSubjectObservationProfile + 1

func TestNativePhonePasswordRecoveryModernInputRetirement(t *testing.T) {
	testNativePhonePasswordRecoveryRequest(t, false, phoneResetModernInputRetirementProfile)
}

// The genuine phone, password, TOTP, original browser and immutable risk
// evidence are supplied by the existing issuance fixture. Only the original
// sealed request-key preparation commits before pending anonymization.
func proveNativeModernPhoneResetRequestRetirement(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, request phone.PasswordResetRequestRequest) {
	t.Helper()
	prepared := prepareNativePhoneResetRequestSubjectProvenance(t, ctx, pool, fresh(), request)
	r, err := request.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	owner := &phoneResetKeyPhase{service: fresh().read(), request: r}
	coordinator, err := owner.service.coordinator(owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := owner.service.requestIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	op := phoneResetRequestOperation()
	requestScope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, Method: "POST", RouteID: op.OperationID}
	caller := r.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	binding, wire, err := coordinator.ResolvePreparedRequestKey(ctx, requestScope, r.IdempotencyKey, intent, caller, kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, owner)
	defer clear(wire)
	if err != nil || binding.Admission.CommandID != prepared.command {
		t.Fatal("native original preparation replay changed ownership", err)
	}
	if matched, err := owner.MatchPhonePasswordResetRequestKeySubject(ctx, binding, wire, prepared.subject); err != nil || !matched {
		t.Fatal("genuine native matcher did not authenticate the original recipient", err)
	}
	if matched, err := owner.MatchPhonePasswordResetRequestKeySubject(ctx, binding, wire, identity.UserID(signinTestUser)); err != nil || matched || prepared.subject == identity.UserID(signinTestUser) {
		t.Fatal("native matcher accepted a different existing recipient", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(prepared.command))
	if err != nil || len(command) != 16 {
		t.Fatal(err)
	}
	var signupCommand []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT b.command_id FROM identity.registration_bindings b JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='identity.password.signup' AND NOT b.accepted_only AND c.state='committed' AND c.terminal_class='committed'`, string(prepared.tenant), string(prepared.subject)).Scan(&signupCommand); err != nil {
		t.Fatal(err)
	}
	scope, selection := nativeModernPhoneResetPendingAdmission(t, ctx, pool, prepared, signupCommand)
	var marker []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT command_key FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&marker); err != nil || len(marker) != 16 {
		t.Fatal("native pending admission lost exact refusal marker", err)
	}
	family := func() [32]byte {
		t.Helper()
		var digest []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT sha256(convert_to(jsonb_build_object('cascade',to_jsonb(a),'password_consumer',to_jsonb(m))::text,'UTF8'))
 FROM identity.user_anonymize_cascades a JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND m.consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&digest); err != nil || len(digest) != 32 {
			t.Fatal("read unchanged admitted family state", err)
		}
		return [32]byte(digest)
	}
	admitted := family()
	custody := func() {
		t.Helper()
		var digest []byte
		var original, noEffects bool
		if err := pool.Raw().QueryRow(ctx, `SELECT sha256(convert_to(to_jsonb(m)::text,'UTF8')),
 m.phone_reset_request_preparation_subject_id=$3 AND sha256(m.request_preparation_ciphertext)=$4 AND m.request_preparation_erased_by IS NULL,
 NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims k WHERE k.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM phone_codes.challenges o WHERE o.issue_command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM public.capability_identity_one_use g WHERE g.origin_command_id=$5)
 FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id=$2`, string(prepared.tenant), command, string(prepared.subject), prepared.ciphertext[:], string(prepared.command)).Scan(&digest, &original, &noEffects); err != nil || !original || !noEffects || !bytes.Equal(digest, prepared.mapping[:]) {
			t.Fatal("modern snapshot/failure changed genuine unclaimed original custody", err)
		}
		if family() != admitted {
			t.Fatal("modern input operation acknowledged or changed admitted family state")
		}
	}
	observe := func(service *PhonePasswordResetRequestService, candidate kernel.UserAnonymizeCascadeScope, wantHeld, denied bool) kernel.UserAnonymizePhoneResetRequestModernInputPage {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		page, err := service.ObserveModernResetRequestInputs(ctx, tx, candidate, selection, "", 1)
		if denied {
			if err == nil || page.Held || page.More || page.NextAfter != "" || len(page.Originals) != 0 {
				t.Fatal("foreign or unselected modern observation returned a snapshot", err)
			}
			return page
		}
		if err != nil || page.Held != wantHeld || page.More || page.NextAfter != "" {
			t.Fatal("modern native observation returned incorrect bounded state", err)
		}
		if wantHeld && len(page.Originals) != 0 {
			t.Fatal("hold exposed modern input candidates")
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return page
	}
	stage := func(service *PhonePasswordResetRequestService, candidate kernel.UserAnonymizeCascadeScope, id identity.CommandID, want kernel.UserAnonymizePhoneResetRequestModernInputRetirement, denied, commit bool) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := service.StageModernResetRequestInputRetirement(ctx, tx, candidate, selection, id)
		if denied {
			if err == nil || got != 0 {
				t.Fatal("foreign/unreadable modern original returned actionable retirement", got, err)
			}
			return
		}
		if err != nil || got != want {
			t.Fatal("genuine modern retirement returned incorrect state", got, err)
		}
		if got == kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged {
			assertNativePhoneHistoricalRetirement(t, ctx, tx, scope, command, marker)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit genuine modern input retirement", err)
			}
		}
	}
	keys, err := keyring.New(map[string][]byte{"unrelated-retained-key": bytes.Repeat([]byte{249}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	unreadable := *fresh().read()
	unreadable.crypto = crypto
	withoutOpener := &PhonePasswordResetRequestService{read: func() *phoneResetRequestService { return &unreadable }}
	if matched, err := (&phoneResetKeyPhase{service: &unreadable}).MatchPhonePasswordResetRequestKeySubject(ctx, binding, wire, scope.UserID); err == nil || matched {
		t.Fatal("no-opener control authenticated genuine original")
	}
	observe(withoutOpener, scope, true, false)
	stage(withoutOpener, scope, prepared.command, kernel.UserAnonymizePhoneResetRequestModernInputRetirementHeld, false, true)
	custody()
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	page := observe(withoutOpener, scope, false, false)
	if len(page.Originals) != 1 || page.Originals[0] != prepared.command {
		t.Fatal("selected native snapshot did not return its exact modern original")
	}
	custody()
	stage(withoutOpener, scope, prepared.command, 0, true, false)
	custody()
	foreign := scope
	foreign.TenantID = "another-native-tenant"
	observe(fresh(), foreign, false, true)
	stage(fresh(), foreign, prepared.command, 0, true, false)
	foreign = scope
	foreign.UserID = identity.UserID(signinTestUser)
	observe(fresh(), foreign, false, true)
	stage(fresh(), foreign, prepared.command, 0, true, false)
	unselected := *fresh().read()
	unselected.c.RequestKeys.PhonePasswordResetRequestPreparationProvenance = false
	legacy := &PhonePasswordResetRequestService{read: func() *phoneResetRequestService { return &unselected }}
	observe(legacy, scope, false, true)
	stage(legacy, scope, prepared.command, 0, true, false)
	custody()
	unknown, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	stage(fresh(), scope, unknown, 0, true, false)
	unknownKey, _ := base64.RawURLEncoding.Strict().DecodeString(string(unknown))
	var unknownClaim bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1)`, unknownKey).Scan(&unknownClaim); err != nil || unknownClaim {
		t.Fatal("failed selected original retained speculative refusal", err)
	}
	page = observe(fresh(), scope, false, false)
	if len(page.Originals) != 1 || page.Originals[0] != prepared.command {
		t.Fatal("failed retirement advanced selection past the genuine original")
	}
	stage(fresh(), scope, prepared.command, kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged, false, false)
	custody()
	stage(fresh(), scope, prepared.command, kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged, false, true)
	stage(withoutOpener, scope, prepared.command, kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged, false, true)
	page = observe(fresh(), scope, false, false)
	if len(page.Originals) != 0 {
		t.Fatal("retired modern input remained a live selection candidate")
	}
	if family() != admitted {
		t.Fatal("exact modern disposal retry changed the older admitted Password family")
	}
	result, err := fresh().RequestPasswordReset(ctx, request)
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("ordinary original phone request escaped permanent native refusal", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	assertNativePhoneHistoricalRetirement(t, ctx, tx, scope, command, marker)
	var sameSubject bool
	if err := tx.QueryRow(ctx, `SELECT phone_reset_request_preparation_subject_id=$2 FROM identity.request_key_mappings WHERE command_id=$1`, command, string(scope.UserID)).Scan(&sameSubject); err != nil || !sameSubject {
		t.Fatal("modern retirement changed immutable recipient provenance", err)
	}
	var noUnrelatedEffects bool
	if err := tx.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM phone_codes.challenges o WHERE o.issue_command_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.capability_identity_one_use g WHERE g.origin_command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM audit.identity_command_bindings a WHERE a.command_id=$1)
 AND NOT EXISTS(SELECT 1 FROM public.identity_outbox_bindings e WHERE e.command_id=$1)`, command, string(prepared.command)).Scan(&noUnrelatedEffects); err != nil || !noUnrelatedEffects {
		t.Fatal("modern input retirement created unrelated native effects", err)
	}
}

// The existing pending-admission fixture installs schema and marks the root in
// one call. Modern production must prepare while active, so this fixture uses
// the same checked admission rows after the schema was installed independently.
func nativeModernPhoneResetPendingAdmission(t *testing.T, ctx context.Context, pool *database.Pool, original nativePhoneResetRequestProvenance, signupCommand []byte) (kernel.UserAnonymizeCascadeScope, kernel.UserAnonymizePhoneResetRequestInputSelection) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(id))
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id))
	event := sha256.Sum256(frame)
	selection := kernel.UserAnonymizePhoneResetRequestInputSelection{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, signupCommand}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at) SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, signupCommand}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, []any{string(original.tenant), string(original.subject)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending' FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{string(original.tenant), string(original.subject), string(cascade), command, selection.Contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint) VALUES($1,$2,1,0,'identity/password',1,$3)`, []any{string(original.tenant), string(cascade), selection.Contract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed exact native modern Password admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: original.tenant, UserID: original.subject, CascadeID: cascade, Generation: 1}, selection
}

func installNativePhoneModernResetRequestInputHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	index, err := fs.ReadFile(issuerpg.PhoneResetDeliveryIndexMigrations(), "001_phone_password_reset_origins.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, string(index)); err != nil {
		t.Fatal(err)
	}
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	cascades, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input := kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 13}, Version: 14}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 538, ValidationVersion: 539}
	change := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 543}
	signup, err := (kernel.UserAnonymizeSignupInputMigrationSource{Base: change, Version: 544}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provenance := kernel.PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 540, ValidationVersion: 541}
	cutoff, err := (kernel.PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: provenance, Version: 542}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := (kernel.UserAnonymizePhoneResetRequestInputMigrationSource{Version: 545}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selected := []migrations.Migration{cascades[len(cascades)-1]}
	for _, step := range signup {
		if step.Version() == 538 || step.Version() == 539 {
			selected = append(selected, step)
		}
	}
	selected = append(selected, cutoff...)
	selected = append(selected, signup[len(signup)-2:]...)
	selected = append(selected, phone...)
	base := phoneResetMigrationHistory(func(ctx context.Context) ([]migrations.Migration, error) {
		return append([]migrations.Migration(nil), selected...), ctx.Err()
	})
	historical := kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{Base: base, Version: 546, ValidationVersion: 547}
	modern := kernel.UserAnonymizePhoneResetRequestModernInputRetirementMigrationSource{Base: historical, Version: 548}
	history, err := (kernel.UserAnonymizePhoneResetRequestModernInputSelectionMigrationSource{Base: modern, Version: 549}).Load(ctx)
	if err != nil {
		t.Fatal("load exact native modern histories", err)
	}
	var prefix []migrations.Migration
	for _, step := range cascades {
		if step.Version() >= 500 && step.Version() < 503 {
			prefix = append(prefix, step)
		}
	}
	for _, step := range append(prefix, history...) {
		if step.TransactionMode() == migrations.TransactionModeNone {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native concurrent recipient index", err)
			}
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install exact native modern input phase", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
