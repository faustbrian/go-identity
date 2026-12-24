//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationPhoneResetRequestOutputs(t *testing.T) {
	proveReferencePhoneResetRequestSweepGraph(t, false)
}

func TestReferencePostgresUserAnonymizationPhoneResetRequestInputs(t *testing.T) {
	proveReferencePhoneResetRequestSweepGraph(t, true)
}

func proveReferencePhoneResetRequestSweepGraph(t *testing.T, includeInputs bool) {
	t.Helper()
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		phoneResetRequestOutputs: &referencePhoneResetRequestOutputFixture{includeInputs: includeInputs},
	}, true)
}

type referencePhoneResetRequestOutputFixture struct {
	includeInputs bool
	historical    *referencePhoneResetRequestHistoricalInputFixture
	modern        *referencePhoneResetRequestModernInputFixture
	// suppression retains the modern histories request suppression builds on
	// and selects suppression itself, instead of a modern retirement proof.
	suppression *referencePhoneResetSuppressionFixture
}

// retainsModernHistories reports a profile that installs the modern
// request-input and historical-input retirement histories as history only.
func (fixture *referencePhoneResetRequestOutputFixture) retainsModernHistories() bool {
	return fixture.modern != nil || fixture.suppression != nil
}

func (fixture *referencePhoneResetRequestOutputFixture) configure(c *reference.StoreConfiguration) {
	if fixture.retainsModernHistories() {
		c.UserAnonymization.RetainPhonePasswordResetRequestOutputSweepHistory = true
		c.UserAnonymization.RetainPhonePasswordResetRequestInputSweepHistory = true
		c.UserAnonymization.RetainPhonePasswordResetRequestHistoricalInputRetirementHistory = true
		return
	}
	c.UserAnonymization.EnablePhonePasswordResetRequestOutputSweep = true
	c.UserAnonymization.EnablePhonePasswordResetRequestInputSweep = fixture.includeInputs
}

func (fixture *referencePhoneResetRequestOutputFixture) install(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	// Retain the actual predecessor email guard/index; neither email dispatch
	// nor queued delivery is selected by this phone-request worker.
	installReferenceResetDeliveryAnonymizationIndex(t, ctx, f, stores, features)
	installReferenceResetRequestOutputHistory(t, ctx, f, stores, features)
	type nativeHistory struct {
		source    func() (migrations.Source, error)
		namespace string
	}
	selectedHistories := []nativeHistory{
		{stores.UserAnonymizationPhoneResetRequestOriginMigrationSource, reference.UserAnonymizationPhoneResetRequestOriginIndexNamespace},
		{stores.UserAnonymizationPhoneResetRequestOutputMigrationSource, reference.UserAnonymizationPhoneResetRequestOutputMigrationNamespace},
	}
	if fixture.includeInputs {
		selectedHistories = append(selectedHistories, nativeHistory{
			stores.UserAnonymizationPhoneResetRequestInputMigrationSource, reference.UserAnonymizationPhoneResetRequestInputMigrationNamespace,
		})
	}
	for _, selected := range selectedHistories {
		if err := features.Initialize(ctx); err == nil {
			t.Fatal("phone request worker initialized before all selected native prerequisites")
		}
		source, err := selected.source()
		if err != nil {
			t.Fatal(err)
		}
		db := stdlib.OpenDBFromPool(f.pool.Raw())
		backend, err := migrationdb.New(db)
		if err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		namespace, err := backend.ForNamespace(selected.namespace)
		if err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source, namespace)
		if err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		_, err = runner.Up(ctx)
		_ = db.Close()
		if err != nil {
			t.Fatal("install exact native phone request prerequisite", err)
		}
	}
	if fixture.retainsModernHistories() {
		source, err := stores.UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationSource(ctx)
		if err != nil {
			t.Fatal(err)
		}
		installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace)
	}
	if fixture.suppression != nil {
		fixture.suppression.install(t, ctx, f, stores, features)
	}
}

// Invoke after the genuine HTTPS completion proof has admitted its real held
// administrator cascade, disposed completion output and lawfully released the
// hold. The original request's separate output remains intact. Old completion-
// only profiles explicitly leave this optional request worker unselected.
func proveReferencePhoneResetRequestOutputSweep(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope, completion identity.RecoveryQuery, caller authorization.DecisionContext) {
	t.Helper()
	if modern, ok := ctx.Value(referencePhoneResetRequestModernInputContextKey{}).(*referencePhoneResetRequestModernInputFixture); ok {
		modern.prove(t, ctx, f, features, scope)
		return
	}
	if historical, ok := ctx.Value(referencePhoneResetRequestHistoricalInputContextKey{}).(*referencePhoneResetRequestHistoricalInputFixture); ok {
		historical.prove(t, ctx, f, features, scope)
	}
	worker, err := features.UserAnonymizationPhoneResetRequestOutputs()
	if !f.phoneResetRequestOutputs {
		if !errors.As(err, new(identity.UnavailableError)) || worker != nil {
			t.Fatal("unselected phone request output worker became available", err)
		}
		return
	}
	if err != nil || worker == nil {
		t.Fatal("selected phone request output worker unavailable", err)
	}
	if p := f.phoneResetRequestOutputDurable; p != nil {
		p.prove(t, ctx, f, features, scope, completion, caller)
		return
	}
	rows, err := f.pool.Raw().Query(ctx, `SELECT g.origin_command_id,
 j.state='committed' AND j.terminal_class='committed' AND j.preparation_profile=2
 AND j.command_plan IS NOT NULL AND j.preparation_ciphertext IS NOT NULL
 AND j.preparation_ciphertext_generation=j.preparation_started_generation
 AND NOT k.retired AND g.origin_fingerprint=k.fingerprint AND g.origin_generation=j.generation
 AND (SELECT count(*) FROM public.capability_identity_one_use other WHERE other.tenant_id=g.tenant_id AND other.subject_id=g.subject_id
  AND other.purpose=g.purpose AND other.origin_command_id=g.origin_command_id)=1
 FROM public.capability_identity_one_use g
 JOIN identity.commands j ON j.tenant_id=g.tenant_id AND j.purpose='identity.phone.password-reset-request'
 AND j.command_id=decode(translate(g.origin_command_id,'-_','+/')||'==','base64')
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(j.tenant_id,j.purpose,j.command_id)
 WHERE g.tenant_id=$1 AND g.subject_id=$2 AND g.purpose='identity.phone.password-reset-complete'
	 ORDER BY g.origin_command_id LIMIT 3`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		t.Fatal("read genuine original phone requests", err)
	}
	type originalRequest struct {
		commandID        identity.CommandID
		key              []byte
		retained, output string
		assertRecovery   func()
	}
	var originals []originalRequest
	var commandIDs []string
	for rows.Next() {
		var originalID string
		var eligible bool
		if err := rows.Scan(&originalID, &eligible); err != nil || !eligible {
			rows.Close()
			t.Fatal("original phone request lacks genuine committed output and unambiguous canonical grant custody", err)
		}
		commandID, err := identity.ParseCommandID(originalID)
		if err != nil || len(commandIDs) > 0 && originalID <= commandIDs[len(commandIDs)-1] {
			rows.Close()
			t.Fatal("genuine request origins lost canonical C-text ordering", err)
		}
		key, err := base64.RawURLEncoding.Strict().DecodeString(originalID)
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		originals = append(originals, originalRequest{commandID: commandID, key: key})
		commandIDs = append(commandIDs, originalID)
	}
	if err := rows.Err(); err != nil || len(originals) != 2 {
		t.Fatal("paged phone request proof requires exactly two genuine retained originals for the same target", len(originals), err)
	}
	caller = caller.Clone()
	caller.Request.Action = "identity.phone.password-reset-request"
	reset, err := features.PhonePasswordReset()
	if err != nil {
		t.Fatal(err)
	}
	for i := range originals {
		query := completion
		query.CommandID, query.RecordID, query.OperationID = originals[i].commandID, string(originals[i].commandID), "identity.phone.password-reset-request"
		original, err := reset.RecoverPasswordResetRequest(ctx, query, caller)
		if err != nil || original.CommandID != query.CommandID || original.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine original request safe recovery unavailable", err)
		}
		originals[i].assertRecovery = func() {
			t.Helper()
			got, err := reset.RecoverPasswordResetRequest(ctx, query, caller)
			if err != nil || got != original {
				t.Fatal("paged generated-output sweep changed an original proof-free phone request receipt", err)
			}
		}
	}
	assertRecoveries := func() {
		t.Helper()
		for _, original := range originals {
			original.assertRecovery()
		}
	}
	observe := func(index int) (string, string, bool, bool) {
		t.Helper()
		var retained, output string
		var present, marked bool
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneResetRequestOutputCustodySQL,
			string(scope.TenantID), originals[index].key, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), commandIDs).Scan(&retained, &output, &present, &marked); err != nil || len(retained) != 64 || len(output) != 64 {
			t.Fatal("observe original phone request output and native custody", err)
		}
		return retained, output, present, marked
	}
	for i := range originals {
		retained, output, present, marked := observe(i)
		if !present || marked {
			t.Fatal("both genuine original request outputs must be retained before the sweep")
		}
		originals[i].retained, originals[i].output = retained, output
	}
	assertCustody := func(disposed int) {
		t.Helper()
		for i, original := range originals {
			retained, output, present, marked := observe(i)
			if retained != original.retained {
				t.Fatal("paged request sweep changed retained original custody or another command")
			}
			if i < disposed {
				if output == original.output || present || !marked {
					t.Fatal("disposed page lost its exact original output marker")
				}
			} else if output != original.output || !present || marked {
				t.Fatal("bounded request page changed an unvisited genuine original output")
			}
		}
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold AND status='suspended' AND privacy_disposition='anonymization-pending'`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("place only the actual pending phone target's current hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{Held: true}) {
			t.Fatal("held phone request sweep exposed progress", err)
		}
		assertCustody(0)
		assertRecoveries()
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != pending {
			t.Fatal("held phone request sweep changed original output or pending admission")
		}
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the actual phone request fixture hold", err)
	}
	pending.holdVersion++
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if got, err := worker.Sweep(cancelled, scope, "", 1); !errors.Is(err, context.Canceled) || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{}) {
		t.Fatal("cancelled phone request sweep exposed progress", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.commands ADD CONSTRAINT reference_phone_request_output_fixture_stop CHECK(phone_reset_request_output_erased_cascade_id IS NULL) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	got, failed := worker.Sweep(ctx, scope, "", 1)
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.commands DROP CONSTRAINT reference_phone_request_output_fixture_stop`); err != nil {
		t.Fatal("remove disposable output failure constraint", err)
	}
	if failed == nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{}) {
		t.Fatal("failed output transition exposed cursor or drained state", failed)
	}
	assertCustody(0)
	assertRecoveries()
	first, second := originals[0].commandID, originals[1].commandID
	if got, err := worker.Sweep(ctx, scope, "", 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: first, Disposed: 1}) {
		t.Fatal("limit-one first page did not dispose exactly one original with non-drained continuation", err)
	}
	assertCustody(1)
	assertRecoveries()
	// Retrying the original cursor, as after an unobserved committed reply,
	// must skip that disposed original and retain the still-unvisited second.
	for range 2 {
		got, err := worker.Sweep(ctx, scope, "", 1)
		if err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: first}) {
			t.Fatal("empty replay page lost its inspected cursor or falsely drained before the second genuine original", err)
		}
		assertCustody(1)
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("phone request output retry changed retained custody or acknowledged account cleanup")
		}
		assertRecoveries()
	}
	if got, err := worker.Sweep(ctx, scope, first, 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: second, Drained: true, Disposed: 1}) {
		t.Fatal("second cursor page did not dispose only the remaining genuine original", err)
	}
	assertCustody(2)
	assertRecoveries()
	if got, err := worker.Sweep(ctx, scope, first, 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: second, Drained: true}) {
		t.Fatal("second-page replay repeated output disposition or lost final inspected cursor", err)
	}
	if got, err := worker.Sweep(ctx, scope, second, 1); err != nil || got != (reference.UserAnonymizationPhoneResetRequestOutputSweepResult{Drained: true}) {
		t.Fatal("exhausted phone request cursor repeated work or failed to drain", err)
	}
	assertCustody(2)
	assertRecoveries()
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("draining both genuine original output pages acknowledged pending account cleanup")
	}
	if f.phoneResetRequestInputs {
		proveReferencePhoneResetRequestInputSweep(t, ctx, f, features, scope, commandIDs, assertRecoveries)
	}
}

// Only opaque digests leave PostgreSQL. Every other command includes the
// already-disposed phone completion, preserving its independent marker/history.
const referencePhoneResetRequestOutputCustodySQL = `SELECT
 encode(sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','phone_reset_request_output_erased_cascade_id','phone_reset_request_output_erased_generation'],
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'input',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity.request_key_mappings k WHERE k.tenant_id=$1 AND k.command_id=$2),
 'other_commands',(SELECT jsonb_agg(CASE WHEN c.purpose='identity.phone.password-reset-request'
  AND translate(rtrim(encode(c.command_id,'base64'),'='),'+/','-_')=ANY($6::text[])
  THEN to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','phone_reset_request_output_erased_cascade_id','phone_reset_request_output_erased_generation']
  ELSE to_jsonb(c) END ORDER BY c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.capability_id) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=$1),
 'otp',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.challenge_id) FROM otp_store.challenges o WHERE o.tenant_id=$1),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1),
 'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'factor_authority',(SELECT to_jsonb(f) FROM identity_mfa.factor_authorities f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'risk',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.record_id) FROM risk_store.issued_evidence r WHERE r.tenant_id=$1 AND r.user_id=$3),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.tenant_id=$1 AND a.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1 AND e.command_id=$2)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation=j.preparation_started_generation,
 COALESCE(j.preparation_ciphertext IS NULL AND j.preparation_ciphertext_generation IS NULL
 AND j.phone_reset_request_output_erased_cascade_id=$4 AND j.phone_reset_request_output_erased_generation=$5::text::numeric,false)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-request' AND j.command_id=$2`
