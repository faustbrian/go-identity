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

func TestUserAnonymizationPasswordResetRequestOutputDurableRequiresSweep(t *testing.T) {
	var invalid identity.InvalidInputError
	err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{
		EnablePasswordResetRequestOutputDurableProgress: true,
	}})
	if !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_password_reset_request_output_progress" {
		t.Fatal("durable-only reset-request selection must fail before graph work", err)
	}
}

func TestUserAnonymizationPasswordResetRequestOutputDurableRetainsSeparateHistory(t *testing.T) {
	ctx := t.Context()
	n := &userAnonymizationState{resetRequestOutputHistory: true}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	legacy, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(legacy) != 2 {
		t.Fatal("read unchanged reset-request output history", err)
	}
	n.resetRequestOutputDurableHistory = true
	retained, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(retained) != 3 || !slices.Equal(retained[0].history, legacy[0].history) || !slices.Equal(retained[2].history, legacy[1].history) || retained[2].namespace != legacy[1].namespace {
		t.Fatal("retaining durable request progress changed installed disposition history", err)
	}
	expected, err := (kernel.UserAnonymizePasswordResetRequestOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil || retained[1].namespace != "identity_user_anonymization_reset_req_progress" || !slices.Equal(retained[1].history, expected) || retained[1].nativeOnly {
		t.Fatal("durable request progress did not select its exact separate transactional history", err)
	}
	if got, err := (FeatureSet{state: stores.state}).UserAnonymizationPasswordResetRequestOutputs(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining durable request progress activated dispatch")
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
			t.Fatalf("selected durable request history cannot enter native migration discovery: namespace=%q err=%v", history.namespace, err)
		}
	}

	n.passwordResetOutputHistory = true
	n.passwordResetOutputDurableHistory = true
	combined, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(combined) != 5 {
		t.Fatal("compose independent completion and request progress histories", err)
	}
	for _, history := range retained {
		found := false
		for _, candidate := range combined {
			if candidate.namespace == history.namespace && slices.Equal(candidate.history, history.history) {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("combining request and completion progress changed installed request history")
		}
	}
}

func TestUserAnonymizationPasswordResetRequestOutputDurableRequiresExplicitLiveWorker(t *testing.T) {
	const tenant identity.TenantID = "test-durable-email-reset-request"
	n := &userAnonymizationState{resetRequestOutputs: &passwordpg.Repository{}}
	s := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{string(tenant): {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, userAnonymization: n}}
	worker, err := (FeatureSet{state: s}).UserAnonymizationPasswordResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant}
	assertUnavailable := func() {
		t.Helper()
		if got, err := worker.DurableProgress(t.Context(), scope); got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable reset-request observer did not fail before database access")
		}
		if got, err := worker.SweepDurable(t.Context(), scope, "", 1); got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable reset-request dispatch did not fail before database access")
		}
		if s.active != 0 {
			t.Fatal("failed durable reset-request admission retained a borrowed graph lifetime")
		}
	}
	assertUnavailable()
	n.resetRequestOutputDurable = true
	n.resetRequestOutputs = nil
	assertUnavailable()
	n.resetRequestOutputs = &passwordpg.Repository{}
	s.closed = true
	assertUnavailable()
}

func TestUserAnonymizationPasswordResetRequestOutputDurableInputAdmission(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPasswordResetRequestOutputWorker
	if got, err := worker.DurableProgress(ctx, kernel.UserAnonymizeCascadeScope{}); got != (kernel.UserAnonymizePasswordResetRequestOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil durable reset-request observer did not fail closed")
	}
	for _, limit := range []int{1, 16, 32} {
		if got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", limit); got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("valid native request page bound did not reach closed-worker admission")
		}
	}
	for _, limit := range []int{0, 33} {
		got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", limit)
		var invalid identity.InvalidInputError
		if got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) || !errors.As(err, &invalid) || invalid.Field != "password_reset_request_output_progress_limit" {
			t.Fatal("durable reset-request page accepted an unbounded limit or returned the wrong family error")
		}
	}
	got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "malformed", 1)
	var invalid identity.InvalidInputError
	if got != (passwordpg.UserAnonymizePasswordResetRequestOutputProgressResult{}) || !errors.As(err, &invalid) || invalid.Field != "password_reset_request_output_progress_cursor" {
		t.Fatal("durable reset-request page accepted a malformed text predecessor or returned the wrong family error")
	}
}
