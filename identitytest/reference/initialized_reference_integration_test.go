//go:build integration

package referencetest_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	referencetest "github.com/faustbrian/go-identity/identitytest/reference"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
)

// The existing testenv PostgreSQL fixture owns the container. This caller owns
// one isolated child database, its pool and the ordinary Reference graph. Only
// the listener/client belong to HandlerFixture; no test-only routes are used.
func TestHandlerFixtureInitializedReferencePostgresHTTPS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Fatal("requires TEST_DATABASE_URL from the disposable PostgreSQL fixture")
	}
	configure := func(config *database.PoolConfig) error {
		checkHost := func(host string) bool {
			return host == "localhost" || net.ParseIP(host).IsLoopback()
		}
		if !checkHost(config.ConnConfig.Host) {
			return errors.New("test PostgreSQL must use loopback")
		}
		for _, fallback := range config.ConnConfig.Fallbacks {
			if !checkHost(fallback.Host) {
				return errors.New("test PostgreSQL fallback must use loopback")
			}
		}
		config.ConnConfig.RuntimeParams["search_path"] = "public"
		return nil
	}
	admin, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 1, Configure: configure})
	if err != nil {
		t.Fatal("cannot connect to the disposable PostgreSQL fixture")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := admin.Close(cleanup); err != nil {
			t.Error("fixture admin pool cleanup failed")
		}
	})
	// This generated name contains only ASCII letters/digits/underscore, never
	// DSN data or a caller-provided identifier. Only this database is removed.
	name := "reference_handler_" + strings.ToLower(rand.Text())
	if _, err := admin.Raw().Exec(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
		t.Fatal("cannot create the isolated consumer database")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Raw().Exec(cleanup, `DROP DATABASE "`+name+`"`); err != nil {
			t.Error("isolated consumer database cleanup failed")
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		if err := configure(config); err != nil {
			return err
		}
		config.ConnConfig.Database = name
		return nil
	}})
	if err != nil {
		t.Fatal("cannot open the isolated consumer pool")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error("isolated consumer pool cleanup failed")
		}
	})
	fixture, err := referencetest.NewHandlerFixture(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	config := selectedReferenceConfiguration(t)
	config.DurableAdmission.Timeout = 5 * time.Second
	config.Migrations = &reference.MigrationApplyPolicy{
		TenantID: "deployment", ActorID: "operator", LookupKey: [32]byte{8},
		LockTimeout: time.Second, CleanupTimeout: time.Second,
	}
	server, stores, features := composeSelectedReferenceGraph(t, fixture.Origin(), pool, config)
	// Stop accepting requests before the borrowed graph and pool drain.
	t.Cleanup(func() { _ = fixture.Close() })
	if err := fixture.Start(server); err != nil {
		t.Fatal(err)
	}
	client := fixture.Client()
	request := func(path string, status int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.Origin()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("Reference HTTPS request failed")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil || len(body) > 4096 || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatalf("Reference response contract failed for %s: status=%d", path, response.StatusCode)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("public selected operation lost its native cache/cookie contract")
		}
		return body
	}
	request("/healthz", http.StatusOK)
	if body := request("/readyz", http.StatusServiceUnavailable); string(body) != "{\"ready\":false}\n" {
		t.Fatal("fixture manufactured initial readiness")
	}
	request("/v1/oauth/provider-list?limit=1", http.StatusServiceUnavailable)

	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "rate-limit/postgres"}
	plan, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(plan.Plan.Steps) == 0 {
		t.Fatal("cannot plan the selected native migrations", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("handler-fixture-migrations"))
	if err != nil {
		t.Fatal(err)
	}
	applied, err := stores.ReferenceMigrationApply(ctx, reference.ReferenceMigrationApplyRequest{
		CommandID: "handler_fixture_migrations_0001", Plan: plan.Plan, IdempotencyKey: key,
	})
	if err != nil || applied.Result.State() != reference.MigrationApplied {
		t.Fatal("selected native migrations were not applied", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("ordinary Reference initialization failed", err)
	}
	if body := request("/readyz", http.StatusOK); string(body) != "{\"ready\":true}\n" {
		t.Fatal("initialized native readiness was not exposed")
	}
	request("/healthz", http.StatusOK)
	var page struct {
		Page       []json.RawMessage `json:"page"`
		NextCursor string            `json:"nextCursor"`
	}
	if err := json.Unmarshal(request("/v1/oauth/provider-list?limit=1", http.StatusOK), &page); err != nil || page.Page == nil || len(page.Page) != 0 || page.NextCursor != "" {
		t.Fatal("ordinary selected catalog did not return its real empty page")
	}
	request("/v1/oauth/provider-list?limit=0", http.StatusBadRequest)
	if err := fixture.Close(); err != nil {
		t.Fatal(err)
	}
	if !server.Readiness(ctx).Ready || pool.Ping(ctx) != nil {
		t.Fatal("transport fixture closed the caller-owned initialized graph or pool")
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if server.Readiness(ctx).Ready || pool.Ping(ctx) != nil {
		t.Fatal("native graph shutdown lost its boundary with the caller-owned pool")
	}
}
