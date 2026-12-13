//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationAbortedPasswordChangeCustody(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, passwordChangePreparationRecovery: &referencePasswordChangePreparationRecoveryFixture{eraseAfterAdmission: true},
	}, true)
}

func TestReferencePostgresUserAnonymizationAbortedPasswordChangeCustodyDiscovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, passwordChangePreparationRecovery: &referencePasswordChangePreparationRecoveryFixture{eraseAfterAdmission: true, discoverAfterAdmission: true},
	}, true)
}

func installReferenceAbortedPasswordChangeCustodyHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet, discover bool) {
	t.Helper()
	if worker, err := features.UserAnonymizationPasswordChangeUnclaimedInputs(); err == nil || worker != nil {
		t.Fatal("retaining prerequisite history unexpectedly enabled unclaimed retirement")
	}
	if index, err := stores.UserAnonymizationPasswordChangeOutputMigrationSource(); err == nil || index != nil {
		t.Fatal("exact erasure unexpectedly selected the committed-output discovery index")
	}
	unclaimed, err := stores.UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationSource(ctx)
	if err != nil {
		t.Fatal("selected aborted custody did not retain the native unclaimed guards", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, unclaimed, reference.UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("Reference initialized without its selected paired-erasure guard history")
	}
	source, err := stores.UserAnonymizationPasswordChangeAbortedCustodyMigrationSource(ctx)
	if err != nil {
		t.Fatal("load selected native paired-erasure history", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.UserAnonymizationPasswordChangeAbortedCustodyMigrationNamespace)
	observation, err := stores.UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationSource(ctx)
	if !discover {
		if err == nil || observation != nil {
			t.Fatal("exact-only erasure unexpectedly selected the bounded discovery history")
		}
		return
	}
	if err != nil {
		t.Fatal("selected aborted discovery did not expose the shared observation history", err)
	}
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("Reference initialized discovery without the actual writer guard and live index")
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, observation, reference.UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace)
}

func (p *referencePasswordChangePreparationRecoveryFixture) proveErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, committed referenceAnonymizationPasswordChangeOutput, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	if p.query.CommandID == "" || p.query.CommandID == committed.original.CommandID || r == nil || !r.LegalHold ||
		r.Status != identity.RevocationPending || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.UserID != p.query.UserID {
		t.Fatal("paired erasure requires the original aborted change and actual held anonymization")
	}
	worker, err := features.UserAnonymizationPasswordChangeAbortedCustody()
	if err != nil {
		t.Fatal("selected Reference paired-erasure worker unavailable", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	before := observeAbortedPasswordChangeCustody(t, ctx, f, scope, p.query.CommandID)
	if !before.input || !before.output || before.disposed {
		t.Fatal("the genuine aborted change did not retain both ciphertexts before admitted erasure")
	}
	held := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	page, err := worker.Discover(ctx, scope, "", 16)
	if p.discoverAfterAdmission {
		if err != nil || !page.Held || len(page.Originals) != 0 || page.More || page.NextAfter != "" {
			t.Fatal("held discovery exposed an original or progress", err)
		}
	} else if !errors.As(err, new(identity.UnavailableError)) || len(page.Originals) != 0 || page.More || page.NextAfter != "" || page.Held {
		t.Fatal("exact-only mode enabled discovery or exposed material", err)
	}
	for range 2 {
		result, err := worker.Erase(ctx, scope, p.query.CommandID)
		if err != nil || result != kernel.UserAnonymizePasswordChangeAbortedCustodyErasureHeld ||
			observeAbortedPasswordChangeCustody(t, ctx, f, scope, p.query.CommandID) != before ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != held {
			t.Fatal("a current hold did not preserve the exact aborted custody and pending account", err)
		}
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	released := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	keepers := observeReferencePasswordChangePreparationKeepers(t, ctx, f, scope.UserID)
	committedReceipt, committedOutput := committed.observeCustody(t, ctx, f)
	if result, err := worker.Erase(ctx, scope, committed.original.CommandID); err == nil || result != 0 {
		t.Fatal("the paired eraser accepted the separate committed password change")
	}
	original := p.query.CommandID
	if p.discoverAfterAdmission {
		page, err = worker.Discover(ctx, scope, "", 16)
		if err != nil || len(page.Originals) != 1 || page.Originals[0] != p.query.CommandID || page.More || page.NextAfter != "" || page.Held {
			t.Fatal("without a saved ID discovery did not find only the genuine aborted original", err)
		}
		if observeAbortedPasswordChangeCustody(t, ctx, f, scope, p.query.CommandID) != before {
			t.Fatal("discovery erased or changed the original without the exact worker")
		}
		original = page.Originals[0]
	}
	result, err := worker.Erase(ctx, scope, original)
	if err != nil || result != kernel.UserAnonymizePasswordChangeAbortedCustodyErasureStaged {
		t.Fatal("Reference did not commit exact original paired erasure", err)
	}
	if got := observeAbortedPasswordChangeCustody(t, ctx, f, scope, p.query.CommandID); got.input || got.output || !got.disposed || got.immutable != before.immutable {
		t.Fatal("paired erasure retained ciphertext or changed the original immutable command custody")
	}
	fresh, err := features.UserAnonymizationPasswordChangeAbortedCustody()
	if err != nil {
		t.Fatal("reopen the selected exact eraser after commit", err)
	}
	if p.discoverAfterAdmission {
		page, err := fresh.Discover(ctx, scope, "", 16)
		if err != nil || len(page.Originals) != 0 || page.More || page.NextAfter != "" || page.Held {
			t.Fatal("a fresh discovery still found disposed custody or implied another action", err)
		}
	}
	owner, err := features.CookiePasswordChange()
	if err != nil {
		t.Fatal("reopen the original Password recovery owner", err)
	}
	for range 2 {
		retry, err := fresh.Erase(ctx, scope, p.query.CommandID)
		if err != nil || retry != result {
			t.Fatal("a fresh worker could not confirm the same original disposition", err)
		}
		outcome, err := owner.Recover(ctx, p.query, p.caller)
		if !errors.As(err, new(identity.UnavailableError)) || outcome != p.negative {
			t.Fatal("paired erasure did not preserve the original audited negative outcome", err)
		}
		if got := observeAbortedPasswordChangeCustody(t, ctx, f, scope, p.query.CommandID); got.input || got.output || !got.disposed || got.immutable != before.immutable {
			t.Fatal("retry changed the exact original disposition")
		}
	}
	neighborReceipt, neighborOutput := committed.observeCustody(t, ctx, f)
	if !bytes.Equal(neighborReceipt, committedReceipt) || !bytes.Equal(neighborOutput, committedOutput) ||
		observeReferencePasswordChangePreparationKeepers(t, ctx, f, scope.UserID) != keepers ||
		observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != released {
		t.Fatal("paired erasure changed another change, current credentials, or account cascade")
	}
}

type abortedPasswordChangeCustodySnapshot struct {
	input, output, disposed bool
	immutable               string
}

func observeAbortedPasswordChangeCustody(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) abortedPasswordChangeCustodySnapshot {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(key) != 16 {
		t.Fatal("original Password command is not canonical")
	}
	var got abortedPasswordChangeCustodySnapshot
	err = f.pool.Raw().QueryRow(ctx, `SELECT m.request_preparation_ciphertext IS NOT NULL,j.preparation_ciphertext IS NOT NULL,
 coalesce(m.request_preparation_erased_by=a.command_key AND j.password_change_output_erased_cascade_id=a.cascade_id
 AND j.password_change_output_erased_generation=a.generation AND j.preparation_ciphertext_generation IS NULL,false),
 encode(sha256(convert_to(jsonb_build_array(
 to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','password_change_output_erased_cascade_id','password_change_output_erased_generation'],
 to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],to_jsonb(k),
 (SELECT jsonb_agg(jsonb_build_array(to_jsonb(b),to_jsonb(e)) ORDER BY e.record_id)
  FROM audit.identity_command_bindings b JOIN audit.records e ON e.record_id=b.event_id WHERE b.command_id=j.command_id)
 )::text,'UTF8')),'hex')
 FROM identity.commands j JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.request_key_mappings m USING(command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=j.tenant_id AND a.user_id=m.actor_id
 WHERE j.tenant_id=$1 AND j.command_id=$2 AND j.purpose='identity.password.change'
 AND a.cascade_id=$3 AND a.generation=$4::text::numeric AND a.user_id=$5`,
		string(scope.TenantID), key, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID)).
		Scan(&got.input, &got.output, &got.disposed, &got.immutable)
	if err != nil || len(got.immutable) != 64 {
		t.Fatal("observe safe exact aborted original custody", err)
	}
	return got
}
