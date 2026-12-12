//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestNativePhonePasswordRecoveryHistoricalInputObservation(t *testing.T) {
	testNativePhonePasswordRecoveryRequest(t, false, phoneResetHistoricalSubjectObservationProfile)
}

func proveNativeHistoricalPhoneResetRequestSubject(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, request phone.PasswordResetRequestRequest, registered identity.UserID) {
	t.Helper()
	r, err := request.Bindings()
	if err != nil || r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount || string(registered) == string(r.Caller.Request.Subject.ID) {
		t.Fatal("historical preparation lost the genuine recipient or its distinct service actor", err)
	}
	owner := &phoneResetKeyPhase{service: fresh().read(), request: r}
	if owner.service.c.RequestKeys.PhonePasswordResetRequestPreparationProvenance {
		t.Fatal("historical input must originate before provenance selection")
	}
	coordinator, err := owner.service.coordinator(owner, nil)
	if err != nil {
		t.Fatal("compose the actual native keyed request coordinator", err)
	}
	intent, err := owner.service.requestIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	op := phoneResetRequestOperation()
	requestScope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, Method: "POST", RouteID: op.OperationID}
	caller := r.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	feature := kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}
	binding, wire, err := coordinator.ResolvePreparedRequestKey(ctx, requestScope, r.IdempotencyKey, intent, caller, feature, owner)
	defer clear(wire)
	if err != nil || binding.Admission.CommandID == "" || len(wire) == 0 {
		t.Fatal("actual original legacy preparation did not retain bounded custody", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.Admission.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("historical preparation did not assign a canonical native command ID", err)
	}
	var signupCommand []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT b.command_id FROM identity.registration_bindings b
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='identity.password.signup'
 AND NOT b.accepted_only AND c.state='committed' AND c.terminal_class='committed'`,
		string(r.TenantID), string(registered)).Scan(&signupCommand); err != nil || len(signupCommand) != 16 || bytes.Equal(command, signupCommand) {
		t.Fatal("historical test requires actual signup authority distinct from the pending preparation", err)
	}
	scope, pin := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: r.TenantID, SubjectID: registered}, signupCommand)
	selection := kernel.UserAnonymizePhoneResetRequestInputSelection{Contract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion}
	observe := func(want kernel.UserAnonymizePhoneResetRequestHistoricalInputObservation, wantUnavailable bool) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		actual, err := fresh().ObserveHistoricalResetRequestInput(ctx, tx, scope, selection, binding.Admission.CommandID)
		if actual != want || (wantUnavailable && !errors.As(err, new(identity.UnavailableError))) || (!wantUnavailable && err != nil) {
			t.Fatal("invalid historical observation or cleanup authority", err)
		}
		if wantUnavailable {
			return
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// A genuine hold must win even before observation's cutoff history exists.
	observe(kernel.UserAnonymizePhoneResetRequestHistoricalInputHeld, false)
	released, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || released.RowsAffected() != 1 {
		t.Fatal("release only the exact pending fixture's current hold", err)
	}
	observe(0, true)
	input := kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 13}, Version: 14}
	disposition, err := (kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 538, ValidationVersion: 539}).Load(ctx)
	if err != nil || len(disposition) < 2 || disposition[len(disposition)-2].Version() != 538 || disposition[len(disposition)-1].Version() != 539 {
		t.Fatal("load the native shared preparation disposition phases", err)
	}
	base := kernel.PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 540, ValidationVersion: 541}
	history, err := (kernel.PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: base, Version: 542}).Load(ctx)
	if err != nil || len(history) != 3 {
		t.Fatal("load the native provenance and explicit cutoff phases", err)
	}
	for _, step := range append(disposition[len(disposition)-2:], history...) {
		func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install exact native historical-input prerequisite", step.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
	custody := func() [32]byte {
		t.Helper()
		var digest []byte
		var historical, unclaimed bool
		if err := pool.Raw().QueryRow(ctx, `SELECT sha256(convert_to(to_jsonb(m)::text,'UTF8')),
 m.phone_reset_request_preparation_subject_id IS NULL AND m.request_preparation_erased_by IS NULL
 AND m.request_preparation_ciphertext=$3,
 NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.command_id=m.command_id)
 FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id=$2`,
			string(r.TenantID), command, wire).Scan(&digest, &historical, &unclaimed); err != nil || len(digest) != 32 || !historical || !unclaimed {
			t.Fatal("observation changed original pre-claim custody or created effects", err)
		}
		return [32]byte(digest)
	}
	before := custody()
	for range 2 {
		observe(kernel.UserAnonymizePhoneResetRequestHistoricalInputMatch, false)
		if custody() != before {
			t.Fatal("native subject matching mutated the original historical mapping")
		}
	}
	t.Run("native-retirement", func(t *testing.T) {
		proveNativeHistoricalPhoneResetRequestRetirement(t, ctx, pool, fresh, request, scope, selection, binding, wire, custody)
	})
}

func proveNativeHistoricalPhoneResetRequestRetirement(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, request phone.PasswordResetRequestRequest, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, original kernel.RequestKeyPreparationBinding, wire []byte, retained func() [32]byte) {
	t.Helper()
	history := installNativePhoneHistoricalRetirement(t, ctx, pool)
	t.Run("native-range-observation", func(t *testing.T) {
		proveNativeHistoricalPhoneResetRequestRange(t, ctx, pool, fresh, scope, selection, original.Admission.CommandID, history, retained)
	})
	baseline := retained()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.Admission.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var marker []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT command_key FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric`, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&marker); err != nil || len(marker) != 16 {
		t.Fatal("read original pending admission identity", err)
	}
	stage := func(service *PhonePasswordResetRequestService, candidate kernel.UserAnonymizeCascadeScope, id identity.CommandID, want kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirement, denied, commit bool) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := service.StageHistoricalResetRequestInputRetirement(ctx, tx, candidate, selection, id)
		if denied {
			if got != 0 || err == nil {
				t.Fatal("foreign or unauthenticated input returned actionable retirement", got, err)
			}
			return
		}
		if err != nil || got != want {
			t.Fatal("native Password retirement returned the wrong bounded state", got, err)
		}
		if want == kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
			assertNativePhoneHistoricalRetirement(t, ctx, tx, scope, command, marker)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit exact native Password disposition", err)
			}
		}
	}
	// This independently existing base signin subject is fixture-owned, not a
	// second publicly registered phone account or a second public Other admission.
	var independent bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id=$2)`, string(scope.TenantID), signinTestUser).Scan(&independent); err != nil || !independent || string(scope.UserID) == signinTestUser {
		t.Fatal("existing independent fixture subject unavailable", err)
	}
	phase := &phoneResetKeyPhase{service: fresh().read()}
	if match, err := phase.MatchPhonePasswordResetRequestKeySubject(ctx, original, wire, identity.UserID(signinTestUser)); err != nil || match {
		t.Fatal("genuine original did not classify the different existing subject privately", err)
	}
	foreign := scope
	foreign.UserID = identity.UserID(signinTestUser)
	stage(fresh(), foreign, original.Admission.CommandID, 0, true, false)
	foreign = scope
	foreign.TenantID = "another-native-tenant"
	stage(fresh(), foreign, original.Admission.CommandID, 0, true, false)
	if retained() != baseline {
		t.Fatal("foreign admission changed genuine original custody")
	}

	// A valid reconstructed owner with unavailable original keys proves that
	// Held and the exact committed retry do not ask the native opener for input.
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
	if matched, err := (&phoneResetKeyPhase{service: &unreadable}).MatchPhonePasswordResetRequestKeySubject(ctx, original, wire, scope.UserID); err == nil || matched {
		t.Fatal("no-opener control unexpectedly authenticated original input")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	stage(withoutOpener, scope, original.Admission.CommandID, kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld, false, true)
	if retained() != baseline {
		t.Fatal("held native retirement changed original custody")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	stage(withoutOpener, scope, original.Admission.CommandID, 0, true, false)
	if retained() != baseline {
		t.Fatal("unreadable native original left a failed retirement marker")
	}
	unknown, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	stage(fresh(), scope, unknown, 0, true, false)
	unknownKey, err := base64.RawURLEncoding.Strict().DecodeString(string(unknown))
	if err != nil {
		t.Fatal(err)
	}
	var unknownClaim bool
	if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1)`, unknownKey).Scan(&unknownClaim); err != nil || unknownClaim {
		t.Fatal("unknown native input retained speculative refusal", err)
	}
	if retained() != baseline {
		t.Fatal("unknown origin changed actual original custody")
	}
	stage(fresh(), scope, original.Admission.CommandID, kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged, false, false)
	if retained() != baseline {
		t.Fatal("outer rollback did not restore genuine original and unclaimed identity")
	}
	stage(fresh(), scope, original.Admission.CommandID, kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged, false, true)
	stage(withoutOpener, scope, original.Admission.CommandID, kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged, false, true)
	result, err := fresh().RequestPasswordReset(ctx, request)
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("original public phone request escaped permanent native refusal", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	assertNativePhoneHistoricalRetirement(t, ctx, tx, scope, command, marker)
}

func assertNativePhoneHistoricalRetirement(t *testing.T, ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, command, marker []byte) {
	t.Helper()
	var present, retired, noJournal, noDelivery, pending bool
	var erased, source []byte
	if err := tx.QueryRow(ctx, `SELECT m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by,
 k.retired,k.phone_reset_request_preparation_retired_by,
 NOT EXISTS(SELECT 1 FROM identity.commands c WHERE (c.tenant_id,c.purpose,c.command_id)=(m.tenant_id,m.route_id,m.command_id)),
 NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.command_id=m.command_id),
 u.privacy_disposition='anonymization-pending' AND u.status IN ('suspended','banned')
 FROM identity.request_key_mappings m JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.users u ON u.tenant_id=m.tenant_id AND u.user_id=$3
 WHERE m.command_id=$1 AND m.tenant_id=$2`, command, string(scope.TenantID), string(scope.UserID)).Scan(&present, &erased, &retired, &source, &noJournal, &noDelivery, &pending); err != nil || present || !retired || !bytes.Equal(erased, marker) || !bytes.Equal(source, marker) || !noJournal || !noDelivery || !pending {
		t.Fatal("native historical retirement changed more than exact input/refusal custody", err)
	}
}

func installNativePhoneHistoricalRetirement(t *testing.T, ctx context.Context, pool *database.Pool) []migrations.Migration {
	t.Helper()
	index, err := fs.ReadFile(issuerpg.PhoneResetDeliveryIndexMigrations(), "001_phone_password_reset_origins.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, string(index)); err != nil {
		t.Fatal("install exact retained Phone origin prerequisite", err)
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
	// Select the actual nine native predecessor migrations already installed
	// by this fixture or included in this forward suffix, preserving their bytes.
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
	history, err := (kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{Base: base, Version: 546, ValidationVersion: 547}).Load(ctx)
	if err != nil {
		t.Fatal("select exact native retirement history", err)
	}
	for _, step := range history {
		if step.Version() < 543 {
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install native retirement suffix", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return history
}
