//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationPhoneResetRequestModernInput(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		phoneResetRequestOutputs: &referencePhoneResetRequestOutputFixture{
			includeInputs: true, modern: &referencePhoneResetRequestModernInputFixture{},
		},
	}, true)
}

type referencePhoneResetRequestModernInputContextKey struct{}

type referencePhoneResetRequestModernInputFixture struct {
	referencePhoneResetRequestHistoricalInputFixture
}

func (p *referencePhoneResetRequestModernInputFixture) prepare(t *testing.T, ctx context.Context, f liveStores,
	start func(string) (sessionhttp.PreAuthResponse, []*http.Cookie),
	call func(string, any, string, []*http.Cookie) (*http.Response, []byte),
) {
	t.Helper()
	if p.config.PhonePasswordReset == nil || !p.config.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance {
		t.Fatal("modern input must be prepared by the actual provenance-enabled writer")
	}
	p.prepareSealedInput(t, ctx, f, start, call, "modern-phone-reset-input")
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.original))
	if err != nil {
		t.Fatal(err)
	}
	var attributed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT m.phone_reset_request_preparation_subject_id IS NOT NULL
 AND EXISTS(SELECT 1 FROM identity.users u WHERE u.tenant_id=m.tenant_id
 AND u.user_id=m.phone_reset_request_preparation_subject_id AND u.status='active')
 FROM identity.request_key_mappings m
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.route_id='identity.phone.password-reset-request'
 AND m.request_preparation_ciphertext IS NOT NULL`, otpTenant, key).Scan(&attributed); err != nil || !attributed {
		t.Fatal("genuine modern preparation did not retain the active recipient's native provenance", err)
	}
}

func (p *referencePhoneResetRequestModernInputFixture) prove(t *testing.T, ctx context.Context, f liveStores, prepared reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	if worker, err := prepared.UserAnonymizationPhoneResetRequestModernInputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("history-only Reference graph exposed modern input retirement", err)
	}
	if p.original == "" {
		t.Fatal("modern retirement requires the genuine unclaimed prepared original")
	}
	selectModern := func(selected *reference.UserAnonymizationConfiguration) {
		selected.RetainPhonePasswordResetRequestOutputSweepHistory = false
		selected.RetainPhonePasswordResetRequestInputSweepHistory = false
		selected.RetainPhonePasswordResetRequestHistoricalInputRetirementHistory = false
		selected.EnablePhonePasswordResetRequestModernInputRetirement = true
	}
	_, stores, features, _ := composeReferencePasswordPrivacyCutover(t, p.config, p.dependencies, p.workerConfigs, selectModern)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("modern input retirement initialized before its native guard and concurrent selection index")
	}
	source, err := stores.UserAnonymizationPhoneResetRequestModernInputRetirementMigrationSource(ctx)
	if err != nil {
		t.Fatal("modern-only selection did not retain its native predecessor histories", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.UserAnonymizationPhoneResetRequestModernInputRetirementMigrationNamespace)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize selected modern input retirement after its exact native histories", err)
	}
	if worker, err := features.UserAnonymizationPhoneResetRequestHistoricalInputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("modern-only selection exposed historical input dispatch", err)
	}
	if worker, err := features.UserAnonymizationPhoneResetRequestInputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("modern-only selection exposed committed input dispatch", err)
	}
	if worker, err := features.UserAnonymizationPhoneResetRequestOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("modern-only selection exposed generated-output dispatch", err)
	}
	worker, err := features.UserAnonymizationPhoneResetRequestModernInputs()
	if err != nil || worker == nil {
		t.Fatal("selected modern input retirement unavailable", err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.original))
	if err != nil || len(key) != 16 {
		t.Fatal("modern preparation lost its exact native command ID", err)
	}
	observe := func() referencePhoneHistoricalInputSnapshot {
		t.Helper()
		var got referencePhoneHistoricalInputSnapshot
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneModernInputCustodySQL,
			string(scope.TenantID), key, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
			Scan(&got.present, &got.marked, &got.retired, &got.exactMarker, &got.noJournal, &got.noDelivery, &got.pending, &got.retained, &got.input); err != nil || len(got.retained) != 64 || len(got.input) != 64 {
			t.Fatal("observe exact modern preparation, recipient and native retirement custody", err)
		}
		return got
	}
	before := observe()
	if !before.present || before.marked || before.retired || before.exactMarker || !before.noJournal || !before.noDelivery || !before.pending {
		t.Fatal("modern witness did not retain genuine unclaimed input and pending Password admission")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	page, err := worker.Observe(ctx, scope, "", 32)
	wantPage := kernel.UserAnonymizePhoneResetRequestModernInputPage{Originals: []identity.CommandID{p.original}}
	if err != nil || !reflect.DeepEqual(page, wantPage) || observe() != before || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("finite modern observation did not return only the genuine unclaimed original without effects", err)
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	heldAdmission := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	held := observe()
	for range 2 {
		page, err := worker.Observe(ctx, scope, "", 32)
		if err != nil || !reflect.DeepEqual(page, kernel.UserAnonymizePhoneResetRequestModernInputPage{Held: true}) {
			t.Fatal("held modern observation exposed candidates or cursor progress", err)
		}
		got, err := worker.Retire(ctx, scope, p.original)
		if err != nil || got != kernel.UserAnonymizePhoneResetRequestModernInputRetirementHeld || observe() != held || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != heldAdmission {
			t.Fatal("held modern retirement changed input, native custody or pending account admission", err)
		}
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	pending = observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	before = observe()
	got, err := worker.Retire(ctx, scope, p.original)
	if err != nil || got != kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged {
		t.Fatal("Reference did not commit the exact modern original's authenticated input retirement", err)
	}
	after := observe()
	want := before
	want.present, want.marked, want.retired, want.exactMarker = false, true, true, true
	want.input = after.input
	if after != want || after.input == before.input || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("modern retirement changed recipient, another input, execution, grants, delivery, Password acknowledgement or account phase")
	}
	_, _, reconstructed, _ := composeReferencePasswordPrivacyCutover(t, p.config, p.dependencies, p.workerConfigs, selectModern)
	if err := reconstructed.Initialize(ctx); err != nil {
		t.Fatal("initialize reconstructed modern retirement graph", err)
	}
	reopened, err := reconstructed.UserAnonymizationPhoneResetRequestModernInputs()
	if err != nil || reopened == nil {
		t.Fatal("reopen modern input retirement worker", err)
	}
	for range 2 {
		got, err := reopened.Retire(ctx, scope, p.original)
		if err != nil || got != kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged || observe() != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("same-original modern retry changed committed input retirement or retained custody", err)
		}
	}
	page, err = reopened.Observe(ctx, scope, "", 32)
	if err != nil || !reflect.DeepEqual(page, kernel.UserAnonymizePhoneResetRequestModernInputPage{}) || observe() != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("retired modern input remained observable or observation acknowledged Password cleanup", err)
	}
}

// Only opaque digests and native custody predicates leave PostgreSQL. Recipient
// provenance remains in the retained digest; only the original's ciphertext,
// disposition and newly created permanent command refusal may change.
const referencePhoneModernInputCustodySQL = `SELECT
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by IS NOT NULL,
 COALESCE(k.retired,false),COALESCE(k.retired AND k.phone_reset_request_preparation_retired_by=a.command_key
 AND m.request_preparation_erased_by=a.command_key,false),
 NOT EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=m.command_id),
 NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.command_id=m.command_id),
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND a.state='pending'
 AND EXISTS(SELECT 1 FROM identity.user_anonymize_consumers c WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)
 AND c.consumer_id='identity/password'),
 encode(sha256(convert_to(jsonb_build_object(
 'mapping',to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],
 'other_inputs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id<>$2),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.tenant_id=$1),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=$1),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.capability_id) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1),
 'otp',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.challenge_id) FROM otp_store.challenges o WHERE o.tenant_id=$1),
 'password',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.consumer_id) FROM identity.user_anonymize_consumers c WHERE c.tenant_id=$1)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(k),m.request_preparation_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex')
 FROM identity.request_key_mappings m
 LEFT JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=m.tenant_id AND a.user_id=$3 AND a.cascade_id=$4 AND a.generation=$5::text::numeric
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.route_id='identity.phone.password-reset-request'
 AND m.phone_reset_request_preparation_subject_id=$3`
