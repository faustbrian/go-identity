//go:build integration

package reference_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// TestReferencePostgresAPIKeyRetireRetainedRevision drives the trusted retire
// step through the Reference graph: refused without a retained selection,
// refused as not ready until the command-effects key index exists, and
// refused definitely before the cutoff and while a retained key and its
// command effect remain. Reference has no evidence purge, so a full retire
// is proven natively in apikey/postgres.
func TestReferencePostgresAPIKeyRetireRetainedRevision(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyRetainedRetire: true, postgresBaseline: true})
}

func proveReferenceAPIKeyRetainedRetire(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, user identity.UserID) {
	t.Helper()
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	epoch := func() uint64 {
		t.Helper()
		var wire string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, otpTenant, c.APIKey.Configuration.Spec().ID).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseUint(wire, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := features.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); func() bool {
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		return !ok || invalid.Field != "reference_api_key_retained_revision"
	}() {
		t.Fatal("retire ran without a retained selection", err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	key, _ := identity.NewIdempotencyKey([]byte("reference-retire-retained"))
	if _, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "retire retained", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"}); err != nil {
		t.Fatal("Reference key issuance before adoption", err)
	}
	until := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	c = referenceRetainedSelection(t, c, until)
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	adoptReferenceRetained(t, ctx, f, stores, selected, c, "retire")
	if _, err := selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !errors.Is(err, apikeypg.ErrSchemaNotReady) {
		t.Fatal("retire ran without the command-effects key index", err)
	}
	steps, err := (apikeypg.UserAnonymizationMigrationSource{Version: 1, IndexVersion: 2}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, steps[1].UpSQL()); err != nil {
		t.Fatal("command-effects key index", err)
	}
	var conflict identity.ConflictError
	if _, err := selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !errors.As(err, &conflict) {
		t.Fatal("retire ran before the cutoff", err)
	}
	time.Sleep(time.Until(until) + 50*time.Millisecond)
	if _, err := selected.RetireAPIKeyConfigurationRevision(ctx, otpTenant, epoch(), 8); !errors.As(err, &conflict) {
		t.Fatal("retire ran while a retained key and its effect remained", err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1`, otpTenant).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("a refused retire changed the retained row", rows, err)
	}
}
