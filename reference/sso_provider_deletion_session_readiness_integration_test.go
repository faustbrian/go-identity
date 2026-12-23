//go:build integration

package reference

import (
	"context"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The provider-deletion purpose guard is one of several mutually exclusive
// successor names on session_revocations. Readiness needs the one installed
// name to admit the deletion purpose, not every known name to exist.
func TestSSOProviderDeletionSessionReadinessAcceptsAnyKnownGuardWithThePurpose(t *testing.T) {
	port := os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT")
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		t.Fatal("disposable loopback PostgreSQL required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dsn := (&url.URL{Scheme: "postgres", User: url.User("postgres"), Host: net.JoinHostPort("127.0.0.1", port), Path: "/identity_test", RawQuery: "sslmode=disable&search_path=public"}).String()
	pool, err := database.New(ctx, database.Config{DSN: dsn})
	if err != nil {
		t.Fatal("disposable primary unavailable")
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := pool.Close(cleanup); err != nil {
			t.Error("primary cleanup failed")
		}
	})
	const schema = "deletion_readiness"
	owner := &ssoProviderDeletionState{provider: ssopg.ProviderServiceConfig{Session: sessionpg.Config{Schema: schema}}}
	stores := StoreSet{state: &storeState{pool: pool, features: &featureState{ssoProviderDeletionSession: &ssoProviderDeletionSessionState{owner: owner}}}}
	full, err := stores.ssoProviderDeletionSessionMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(full, func(h migrationHistory) bool { return h.namespace == ssoProviderDeletionSessionOwnerHistory })
	if index < 0 {
		t.Fatal("provider deletion owner history missing")
	}
	// Only the introducing purpose step is selected, so readiness reads that
	// guard alone.
	catalog := []migrationHistory{{namespace: ssoProviderDeletionSessionOwnerHistory, guards: full[index].guards,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"}}}
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA `+schema+`; CREATE TABLE `+schema+`.session_revocations(marker bigint PRIMARY KEY, purpose text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if _, err := pool.Raw().Exec(cleanup, `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Error("schema cleanup failed", err)
		}
	})
	for _, row := range []struct {
		name, constraint, check string
		ready                   bool
	}{
		{"deletion after SAML logout", "session_revocations_purpose_sso_saml_v1",
			`purpose IN ('identity.session.revoke-one','identity.sso.saml-logout-start') OR purpose='identity.sso.provider-deletion.session-revoke'`, true},
		{"deletion first", "session_revocations_purpose_check",
			`purpose='identity.session.revoke-one' OR purpose='identity.sso.provider-deletion.session-revoke'`, true},
		{"known name without the deletion purpose", "session_revocations_purpose_sso_saml_v1",
			`purpose IN ('identity.session.revoke-one','identity.sso.saml-logout-start')`, false},
		{"deletion purpose under an unknown name", "session_revocations_purpose_other",
			`purpose='identity.session.revoke-one' OR purpose='identity.sso.provider-deletion.session-revoke'`, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, `ALTER TABLE `+schema+`.session_revocations DROP CONSTRAINT IF EXISTS session_revocations_purpose_sso_saml_v1,
 DROP CONSTRAINT IF EXISTS session_revocations_purpose_check, DROP CONSTRAINT IF EXISTS session_revocations_purpose_other,
 ADD CONSTRAINT `+row.constraint+` CHECK (`+row.check+`)`); err != nil {
				t.Fatal(err)
			}
			present, err := readinessSchemaPresent(ctx, stores.state, catalog)
			if err != nil || present != row.ready {
				t.Fatalf("readiness=%v, want %v", present, row.ready)
			}
		})
	}
}
