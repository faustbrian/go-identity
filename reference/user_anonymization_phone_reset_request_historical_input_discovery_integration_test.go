//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationPhoneResetRequestHistoricalInputDiscovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		phoneResetRequestOutputs: &referencePhoneResetRequestOutputFixture{
			includeInputs: true, historical: &referencePhoneResetRequestHistoricalInputFixture{discovery: true},
		},
	}, true)
}

func (p *referencePhoneResetRequestHistoricalInputFixture) proveDiscovery(t *testing.T, ctx context.Context, f liveStores, exactOnly reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	var zero kernel.UserAnonymizePhoneResetRequestHistoricalInputCursor
	exact, err := exactOnly.UserAnonymizationPhoneResetRequestHistoricalInputs()
	if err != nil || exact == nil {
		t.Fatal("existing exact-only historical retirement worker unavailable", err)
	}
	if _, err := exact.Observe(ctx, scope, zero, 1); err == nil {
		t.Fatal("exact-only historical retirement silently enabled discovery")
	} else if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
		t.Fatal("exact-only historical discovery did not remain unavailable", err)
	}

	modern := *p.config.PhonePasswordReset
	modern.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
	configuration := p.config
	configuration.PhonePasswordReset = &modern
	_, stores, features, _ := composeReferencePasswordPrivacyCutover(t, configuration, p.dependencies, p.workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
		selected.EnablePhonePasswordResetRequestHistoricalInputRetirement = true
		selected.EnablePhonePasswordResetRequestHistoricalInputDiscovery = true
	})
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("historical discovery initialized without its native range prerequisite")
	}
	source, err := stores.UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationSource(ctx)
	if err != nil {
		t.Fatal("select native historical phone input discovery history", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize historical discovery after its separately installed native prerequisite", err)
	}
	if _, err := exact.Observe(ctx, scope, zero, 1); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("installing the index enabled discovery in the exact-only graph", err)
	}
	worker, err := features.UserAnonymizationPhoneResetRequestHistoricalInputs()
	if err != nil || worker == nil {
		t.Fatal("selected historical phone input discovery worker unavailable", err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.original))
	if err != nil || len(key) != 16 {
		t.Fatal("discovery requires the genuine pre-cutoff original", err)
	}
	observeCustody := func() referencePhoneHistoricalInputSnapshot {
		t.Helper()
		var got referencePhoneHistoricalInputSnapshot
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneHistoricalInputCustodySQL,
			string(scope.TenantID), key, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
			Scan(&got.present, &got.marked, &got.retired, &got.exactMarker, &got.noJournal, &got.noDelivery, &got.pending, &got.retained, &got.input); err != nil || len(got.retained) != 64 || len(got.input) != 64 {
			t.Fatal("observe retained historical input and native custody without exporting secrets", err)
		}
		return got
	}
	before := observeCustody()
	if !before.present || before.marked || before.retired || before.exactMarker || !before.noJournal || !before.noDelivery || !before.pending {
		t.Fatal("discovery witness lost its genuine unclaimed pre-cutoff input or pending admission")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	// This fixture also has committed legacy originals. A raw window can
	// advance over them without returning an unclaimed candidate.
	originals := collectReferenceHistoricalDiscovery(t, ctx, worker, scope)
	if len(originals) != 1 || originals[0] != p.original {
		t.Fatalf("discovery returned the wrong set of unclaimed originals: got %d", len(originals))
	}
	if observeCustody() != before || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("discovery changed retained input, native custody, Password acknowledgement or pending admission")
	}

	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	heldAdmission := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	heldCustody := observeCustody()
	for range 2 {
		held, err := worker.Observe(ctx, scope, zero, 1)
		if err != nil || !held.Held || held.More || len(held.Originals) != 0 || held.Next != zero {
			t.Fatal("current hold exposed historical originals or discovery progress", err)
		}
		retired, err := worker.Retire(ctx, scope, originals[0])
		if err != nil || retired != kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld || observeCustody() != heldCustody || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != heldAdmission {
			t.Fatal("current hold allowed retirement of the previously discovered original or changed custody", err)
		}
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	pending = observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	before = observeCustody()
	retired, err := worker.Retire(ctx, scope, originals[0])
	if err != nil || retired != kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("separate exact retirement did not commit the discovered historical original", err)
	}
	after := observeCustody()
	want := before
	want.present, want.marked, want.retired, want.exactMarker = false, true, true, true
	want.input = after.input
	if after != want || after.input == before.input || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("discovered-original retirement changed unrelated retained custody, Password acknowledgement or pending lifecycle")
	}

	reopened, err := features.UserAnonymizationPhoneResetRequestHistoricalInputs()
	if err != nil || reopened == nil {
		t.Fatal("reopen historical discovery without persisted cursor custody", err)
	}
	for range 2 {
		if remaining := collectReferenceHistoricalDiscovery(t, ctx, reopened, scope); len(remaining) != 0 || observeCustody() != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("zero-cursor restart rediscovered a retired input or treated exhaustion as Password clearance")
		}
	}
}

func collectReferenceHistoricalDiscovery(t *testing.T, ctx context.Context, worker *reference.UserAnonymizationPhoneResetRequestHistoricalInputWorker, scope kernel.UserAnonymizeCascadeScope) []identity.CommandID {
	t.Helper()
	var zero, cursor kernel.UserAnonymizePhoneResetRequestHistoricalInputCursor
	var originals []identity.CommandID
	for i := 0; i < 8; i++ {
		page, err := worker.Observe(ctx, scope, cursor, 1)
		if err != nil || page.Held || len(page.Originals) > 1 || (page.Next != zero) != page.More {
			t.Fatalf("invalid discovery window: matches=%d, more=%t, held=%t, err=%v", len(page.Originals), page.More, page.Held, err)
		}
		originals = append(originals, page.Originals...)
		if !page.More {
			return originals
		}
		cursor = page.Next
	}
	t.Fatal("discovery did not exhaust the small native fixture")
	return nil
}
