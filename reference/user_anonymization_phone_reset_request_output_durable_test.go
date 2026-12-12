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

func TestUserAnonymizationPhoneResetRequestOutputDurableRetainsSeparateHistory(t *testing.T) {
	ctx := t.Context()
	n := &userAnonymizationState{resetRequestOutputHistory: true, phoneResetRequestOutputHistory: true}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	load := func() []migrationHistory {
		t.Helper()
		catalog, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		catalog, err = stores.userAnonymizationPhoneResetRequestOutputMigrationCatalog(ctx, catalog)
		if err != nil {
			t.Fatal(err)
		}
		return catalog
	}
	legacy := load()
	n.phoneResetRequestOutputDurableHistory = true
	retained := load()
	if len(retained) != len(legacy)+1 {
		t.Fatal("retaining durable phone request progress did not add exactly its independent history")
	}
	for _, history := range legacy {
		found := false
		for _, candidate := range retained {
			if candidate.namespace == history.namespace && slices.Equal(candidate.history, history.history) {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("retaining durable phone request progress changed installed disposition or origin history")
		}
	}
	expected, err := (kernel.UserAnonymizePhoneResetRequestOutputProgressMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, history := range retained {
		if history.namespace == "identity_user_anon_phone_reset_req_progress" && slices.Equal(history.history, expected) && !history.nativeOnly {
			found = true
		}
	}
	if !found {
		t.Fatal("durable phone request progress did not select its exact separate transactional history")
	}
	if got, err := (FeatureSet{state: stores.state}).UserAnonymizationPhoneResetRequestOutputs(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining durable phone request progress activated dispatch")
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
			t.Fatalf("selected durable phone request history cannot enter native migration discovery: namespace=%q err=%v", history.namespace, err)
		}
	}
}

func TestUserAnonymizationPhoneResetRequestOutputDurableRequiresSweep(t *testing.T) {
	var invalid identity.InvalidInputError
	err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{
		EnablePhoneResetRequestOutputDurableProgress: true,
	}})
	if !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_phone_reset_request_output_progress" {
		t.Fatal("durable-only phone request selection must fail before graph work", err)
	}
}

func TestUserAnonymizationPhoneResetRequestOutputDurableRequiresExplicitLiveWorker(t *testing.T) {
	const tenant identity.TenantID = "test-durable-phone-reset-request"
	n := &userAnonymizationState{phoneResetRequestOutputs: &passwordpg.Repository{}}
	s := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{string(tenant): {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, userAnonymization: n}}
	worker, err := (FeatureSet{state: s}).UserAnonymizationPhoneResetRequestOutputs()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant}
	assertUnavailable := func() {
		t.Helper()
		if got, err := worker.DurableProgress(t.Context(), scope); got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable phone request observer did not fail before database access")
		}
		if got, err := worker.SweepDurable(t.Context(), scope, "", 1); got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("unselected or closed durable phone request dispatch did not fail before database access")
		}
		if s.active != 0 {
			t.Fatal("failed durable phone request admission retained a borrowed graph lifetime")
		}
	}
	assertUnavailable()
	n.phoneResetRequestOutputDurable = true
	n.phoneResetRequestOutputs = nil
	assertUnavailable()
	n.phoneResetRequestOutputs = &passwordpg.Repository{}
	s.closed = true
	assertUnavailable()
}

func TestUserAnonymizationPhoneResetRequestOutputDurableInputAdmission(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPhoneResetRequestOutputWorker
	if got, err := worker.DurableProgress(ctx, kernel.UserAnonymizeCascadeScope{}); got != (kernel.UserAnonymizePhoneResetRequestOutputProgress{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil durable phone request observer did not fail closed")
	}
	for _, limit := range []int{1, 16, 32} {
		if got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", limit); got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("valid native phone request page bound did not reach closed-worker admission")
		}
	}
	for _, limit := range []int{0, 33} {
		got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "", limit)
		var invalid identity.InvalidInputError
		if got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) || !errors.As(err, &invalid) || invalid.Field != "phone_reset_request_output_progress_limit" {
			t.Fatal("durable phone request page accepted an unbounded limit or returned the wrong family error")
		}
	}
	got, err := worker.SweepDurable(ctx, kernel.UserAnonymizeCascadeScope{}, "malformed", 1)
	var invalid identity.InvalidInputError
	if got != (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult{}) || !errors.As(err, &invalid) || invalid.Field != "phone_reset_request_output_progress_cursor" {
		t.Fatal("durable phone request page accepted a malformed text predecessor or returned the wrong family error")
	}
}
