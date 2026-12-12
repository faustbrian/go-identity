package reference

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestUserAnonymizationPhoneResetCompletionOutputDurableRequiresSweep(t *testing.T) {
	var invalid identity.InvalidInputError
	err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{
		EnablePhoneResetCompletionOutputDurableProgress: true,
	}})
	if !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_phone_reset_completion_output_progress" {
		t.Fatal("durable-only phone selection must fail before graph work", err)
	}
}

func TestUserAnonymizationPhoneResetCompletionOutputDurableRetainsSeparateHistory(t *testing.T) {
	ctx := t.Context()
	n := &userAnonymizationState{phoneResetOutputHistory: true}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	legacy, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(legacy) != 2 {
		t.Fatal("read unchanged phone output history", err)
	}
	n.phoneResetOutputDurableHistory = true
	retained, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(retained) != 3 || !slices.Equal(retained[0].history, legacy[0].history) || !slices.Equal(retained[2].history, legacy[1].history) || retained[2].namespace != legacy[1].namespace {
		t.Fatal("retaining durable phone progress changed installed disposition or origin-index history", err)
	}
	expected, err := (kernel.UserAnonymizePhoneResetCompletionOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil || retained[1].namespace != "identity_user_anonymization_ph_reset_progress" || !slices.Equal(retained[1].history, expected) || retained[1].nativeOnly {
		t.Fatal("durable phone progress did not select its exact separate transactional history", err)
	}
	if got, err := (FeatureSet{state: stores.state}).UserAnonymizationPhoneResetCompletionOutputs(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining durable phone progress activated dispatch")
	}

	// sql.Open and namespace selection perform no database IO, but exercise the
	// actual runner's identifier bound for every selected migration history.
	db, err := sql.Open("pgx", "postgres://reference@127.0.0.1/reference?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, history := range retained {
		if _, err := backend.ForNamespace(history.namespace); err != nil {
			t.Fatalf("selected durable phone history cannot enter native migration discovery: namespace=%q err=%v", history.namespace, err)
		}
	}

	n.passwordResetOutputHistory = true
	n.passwordResetOutputDurableHistory = true
	combined, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	email, loadErr := (kernel.UserAnonymizePasswordResetCompletionOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil || loadErr != nil || len(combined) != 5 || !slices.Equal(combined[0].history, legacy[0].history) ||
		combined[1].namespace != "identity_user_anonymization_pw_reset_progress" || !slices.Equal(combined[1].history, email) ||
		combined[2].namespace != retained[1].namespace || !slices.Equal(combined[2].history, retained[1].history) ||
		combined[4].namespace != legacy[1].namespace || !slices.Equal(combined[4].history, legacy[1].history) {
		t.Fatal("combined durable reset families changed independently installed phone or email progress or phone origin history", err, loadErr)
	}
}

func TestUserAnonymizationPhoneResetCompletionOutputDurableRequiresExplicitLiveWorker(t *testing.T) {
	const tenant identity.TenantID = "test-durable-phone-reset"
	n := &userAnonymizationState{phoneResetOutputs: &passwordpg.Repository{}}
	s := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{string(tenant): {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, userAnonymization: n}}
	worker, err := (FeatureSet{state: s}).UserAnonymizationPhoneResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant}
	assertUnavailable := func() {
		t.Helper()
		if got, err := worker.DurableProgress(t.Context(), scope); got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable phone observer did not fail before database access")
		}
		if got, err := worker.SweepDurable(t.Context(), scope, "", 1); got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable phone dispatch did not fail before database access")
		}
		if s.active != 0 {
			t.Fatal("failed durable phone admission retained a borrowed graph lifetime")
		}
	}
	assertUnavailable()
	n.phoneResetOutputDurable = true
	n.phoneResetOutputs = nil
	assertUnavailable()
	n.phoneResetOutputs = &passwordpg.Repository{}
	s.closed = true
	assertUnavailable()
}

func TestUserAnonymizationPhoneResetCompletionOutputDurableInputAdmission(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPhoneResetCompletionOutputWorker
	if got, err := worker.DurableProgress(ctx, kernel.UserAnonymizeCascadeScope{}); got != (kernel.UserAnonymizePhoneResetCompletionOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil durable phone observer did not fail closed")
	}
	if got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", 1); got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil durable phone worker did not fail closed")
	}
	for _, limit := range []int{0, 17} {
		got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", limit)
		var invalid identity.InvalidInputError
		if got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) || !errors.As(err, &invalid) || invalid.Field != "phone_reset_completion_output_progress_limit" {
			t.Fatal("durable phone page accepted an unbounded limit or returned the wrong family error")
		}
	}
	got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "malformed", 1)
	var invalid identity.InvalidInputError
	if got != (passwordpg.UserAnonymizePhoneResetCompletionOutputProgressResult{}) || !errors.As(err, &invalid) || invalid.Field != "phone_reset_completion_output_progress_cursor" {
		t.Fatal("durable phone page accepted a malformed predecessor or returned the wrong family error")
	}
}
