package reference

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestTOTPUnattachedEnrollmentOutputSelectionPreservesOtherHistories(t *testing.T) {
	ctx := context.Background()
	prior := &TOTPAbortedEnrollmentOutputCleanupConfiguration{Enable: true}
	state := &userAnonymizationState{totpAbortedEnrollmentOutputCleanup: prior}
	graph := &featureState{composed: true, userAnonymization: state}
	stores := StoreSet{state: &storeState{features: graph}}
	features := FeatureSet{state: stores.state}

	baseline, err := stores.userAnonymizationMFAOutputMigrationCatalog(ctx, nil)
	if err != nil || len(baseline) != 1 || baseline[0].namespace != totpAbortedEnrollmentOutputNamespace {
		t.Fatalf("attached-only history: len=%d, err=%v", len(baseline), err)
	}
	assertUnavailable := func() {
		t.Helper()
		if worker, err := features.UserAnonymizationTOTPUnattachedEnrollmentOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("unselected dispatch: worker %v, err %v", worker != nil, err)
		}
	}
	assertUnavailable()

	state.totpUnattachedOutputCleanup = &TOTPUnattachedEnrollmentOutputCleanupConfiguration{Enable: true}
	catalog, err := stores.userAnonymizationMFAOutputMigrationCatalog(ctx, nil)
	if err != nil || len(catalog) != 2 || catalog[0].namespace != baseline[0].namespace || catalog[1].namespace != totpUnattachedEnrollmentOutputNamespace {
		t.Fatalf("coexisting histories: len=%d, err=%v", len(catalog), err)
	}
	expected, err := (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog[0].history) != len(baseline[0].history) || len(catalog[1].history) != len(expected) {
		t.Fatal("the optional history changed a prior step or omitted a native step")
	}
	for i, step := range baseline[0].history {
		if got := catalog[0].history[i]; got.Version() != step.Version() || got.Checksum() != step.Checksum() {
			t.Fatalf("previous step %d changed", i)
		}
	}
	for i, step := range expected {
		if got := catalog[1].history[i]; got.Version() != step.Version() || got.Checksum() != step.Checksum() {
			t.Fatalf("unattached history step %d differs from its native source", i)
		}
	}
	assertUnavailable()
	owner := &mfapg.TOTPEnrollmentService{}
	graph.mfaEnrollment = &mfaEnrollmentState{enable: owner}
	worker, err := features.UserAnonymizationTOTPUnattachedEnrollmentOutputs()
	if err != nil || worker == nil || worker.owner != owner {
		t.Fatalf("selected dispatch must borrow the graph's exact TOTP enrollment owner: %v", err)
	}

	state.totpUnattachedOutputCleanup = &TOTPUnattachedEnrollmentOutputCleanupConfiguration{UseInstalledHistory: true}
	catalog, err = stores.userAnonymizationMFAOutputMigrationCatalog(ctx, nil)
	if err != nil || len(catalog) != 1 || catalog[0].namespace != baseline[0].namespace {
		t.Fatalf("installed mode must not replace the preceding managed history: len=%d, err=%v", len(catalog), err)
	}
	assertUnavailable()
	state.totpUnattachedOutputCleanup.Enable = true
	if worker, err := features.UserAnonymizationTOTPUnattachedEnrollmentOutputs(); err != nil || worker == nil || worker.owner != owner {
		t.Fatalf("externally installed history can still explicitly select the native owner: %v", err)
	}
	stores.state.closed = true
	assertUnavailable()
}

func TestTOTPUnattachedEnrollmentOutputRequiresNativeEnrollment(t *testing.T) {
	c := StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{
		TOTPUnattachedEnrollmentOutputs: &TOTPUnattachedEnrollmentOutputCleanupConfiguration{UseInstalledHistory: true},
	}}
	var invalid identity.InvalidInputError
	if err := validateUserAnonymizationSelection(c); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_totp_unattached_enrollment_output" {
		t.Fatalf("external history without its native owner must be refused: %v", err)
	}
}
