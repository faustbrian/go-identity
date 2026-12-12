//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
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
}
