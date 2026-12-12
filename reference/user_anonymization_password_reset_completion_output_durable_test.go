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

func TestUserAnonymizationPasswordResetCompletionOutputDurableNativeNamespace(t *testing.T) {
	// sql.Open and the native namespace selector perform no database IO. This
	// exercises the same bounded ledger-name admission as migration discovery.
	db, err := sql.Open("pgx", "postgres://reference@127.0.0.1/reference?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	n := &userAnonymizationState{passwordResetOutputHistory: true, passwordResetOutputDurableHistory: true}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	catalog, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, history := range catalog {
		if _, err := backend.ForNamespace(history.namespace); err != nil {
			t.Fatalf("selected durable history cannot enter native migration discovery: namespace=%q err=%v", history.namespace, err)
		}
	}
}

func TestUserAnonymizationPasswordResetCompletionOutputDurableRequiresSweep(t *testing.T) {
	var invalid identity.InvalidInputError
	err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{
		EnablePasswordResetCompletionOutputDurableProgress: true,
	}})
	if !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_password_reset_completion_output_progress" {
		t.Fatal("durable-only selection must fail before graph work", err)
	}
}

func TestUserAnonymizationPasswordResetCompletionOutputDurableRequiresExplicitLiveWorker(t *testing.T) {
	const tenant identity.TenantID = "test-durable-email-reset"
	n := &userAnonymizationState{passwordResetOutputs: &passwordpg.Repository{}}
	s := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{string(tenant): {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, userAnonymization: n}}
	worker, err := (FeatureSet{state: s}).UserAnonymizationPasswordResetCompletionOutputs()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant}
	assertUnavailable := func() {
		t.Helper()
		if got, err := worker.DurableProgress(t.Context(), scope); got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable observer did not fail before database access")
		}
		if got, err := worker.SweepDurable(t.Context(), scope, "", 1); got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable dispatch did not fail before database access")
		}
		if s.active != 0 {
			t.Fatal("failed durable admission retained a borrowed graph lifetime")
		}
	}
	assertUnavailable()
	n.passwordResetOutputDurable = true
	n.passwordResetOutputs = nil
	assertUnavailable()
	n.passwordResetOutputs = &passwordpg.Repository{}
	s.closed = true
	assertUnavailable()
}

func TestUserAnonymizationPasswordResetCompletionOutputDurableSelection(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPasswordResetCompletionOutputWorker
	if got, err := worker.DurableProgress(ctx, kernel.UserAnonymizeCascadeScope{}); got != (kernel.UserAnonymizePasswordResetCompletionOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil durable observer did not fail closed")
	}
	if got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", 1); got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil durable worker did not fail closed")
	}
	for _, limit := range []int{0, 17} {
		if got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", limit); got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("durable page accepted an unbounded limit")
		}
	}
	if got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "malformed", 1); got != (passwordpg.UserAnonymizePasswordResetCompletionOutputProgressResult{}) || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("durable page accepted a malformed predecessor")
	}

	n := &userAnonymizationState{passwordResetOutputHistory: true}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	legacy, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(legacy) != 2 {
		t.Fatal("read unchanged reset output history", err)
	}
	n.passwordResetOutputDurableHistory = true
	retained, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(retained) != 3 || !slices.Equal(retained[0].history, legacy[0].history) || !slices.Equal(retained[2].history, legacy[1].history) || retained[2].namespace != legacy[1].namespace {
		t.Fatal("retaining durable reset progress changed installed disposition or origin-index history", err)
	}
	expected, err := (kernel.UserAnonymizePasswordResetCompletionOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil || retained[1].namespace != "identity_user_anonymization_pw_reset_progress" || !slices.Equal(retained[1].history, expected) || retained[1].nativeOnly {
		t.Fatal("durable reset progress did not select its exact separate transactional history", err)
	}
	if got, err := (FeatureSet{state: stores.state}).UserAnonymizationPasswordResetCompletionOutputs(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining durable progress activated dispatch")
	}
	n.passwordChangeOutputHistory = true
	n.passwordChangeOutputDurableHistory = true
	combined, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	changeProgress, loadErr := (kernel.UserAnonymizePasswordChangeOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil || loadErr != nil || len(combined) != 5 || !slices.Equal(combined[0].history, legacy[0].history) ||
		combined[1].namespace != "identity_user_anonymization_pw_change_progress" || !slices.Equal(combined[1].history, changeProgress) ||
		combined[2].namespace != retained[1].namespace || !slices.Equal(combined[2].history, retained[1].history) ||
		combined[4].namespace != legacy[1].namespace || !slices.Equal(combined[4].history, legacy[1].history) {
		t.Fatal("combined durable families changed either independently installed progress or origin history", err, loadErr)
	}
	stores.state.closed = true
	if got, err := (FeatureSet{state: stores.state}).UserAnonymizationPasswordResetCompletionOutputs(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph activated dispatch")
	}
}
