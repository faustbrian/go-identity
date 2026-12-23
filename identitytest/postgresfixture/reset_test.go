package postgresfixture

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-postgres/v3/postgrestest"
)

func TestIdentitytestResetRefusesUnownedInputWithoutIO(t *testing.T) {
	ctx := t.Context()
	foreign := &postgrestest.Database{}
	if _, err := IdentitytestReset(nil, ctx, foreign, IdentitytestResetRequest{Namespace: "identity"}); !errors.Is(err, ErrOwner) {
		t.Fatal("nil owner accepted", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is refused before any IO.
	if _, err := IdentitytestReset(t, nil, foreign, IdentitytestResetRequest{Namespace: "identity"}); !errors.Is(err, ErrContext) {
		t.Fatal("nil context accepted", err)
	}
	if _, err := IdentitytestReset(t, ctx, nil, IdentitytestResetRequest{Namespace: "identity"}); !errors.Is(err, ErrNotFixture) {
		t.Fatal("nil database accepted", err)
	}
	if _, err := IdentitytestReset(t, ctx, foreign, IdentitytestResetRequest{Namespace: "identity"}); !errors.Is(err, ErrNotFixture) {
		t.Fatal("a database this package did not open was accepted", err)
	}
}

func TestResetNamespaceRejectsReservedAndMalformedNames(t *testing.T) {
	for _, ok := range []string{"identity", "a", "tenant_2", strings.Repeat("s", 63)} {
		if !validNamespace(ok) {
			t.Fatalf("valid namespace %q rejected", ok)
		}
	}
	for _, bad := range []string{"", "public", "pg_catalog", "information_schema", "pg_toast", "pg_temp_3", "pg_anything",
		"Identity", "1schema", "a-b", "a b", `a"b`, "a;drop", strings.Repeat("s", 64)} {
		if validNamespace(bad) {
			t.Fatalf("namespace %q accepted", bad)
		}
	}
}

func TestOpenRecordsFixtureOwnershipOnlyAfterSetup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5e9)
	defer cancel()
	failing := func(context.Context, postgrestest.Config) (*postgrestest.Database, error) {
		return nil, errors.New("boom")
	}
	if db, err := open(t, ctx, postgrestest.Config{Setup: func(context.Context, string) error { return nil }}, failing); err == nil || db != nil {
		t.Fatal("failed acquisition returned a database")
	}
	if n := ownedCount(); n != 0 {
		t.Fatal("failed acquisition registered fixture ownership")
	}
}

func TestResetOwnsOnlySchemasSetupCreated(t *testing.T) {
	before := []string{"information_schema", "legacy_ns", "pg_catalog", "pg_toast", "public"}
	after := []string{"fixture_ns", "information_schema", "legacy_ns", "other_ns", "pg_catalog", "pg_toast", "public"}
	if got := createdSchemas(before, after); !slices.Equal(got, []string{"fixture_ns", "other_ns"}) {
		t.Fatalf("created schemas = %v", got)
	}
	// A valid, non-reserved schema that existed before Setup is not owned:
	// Reset refuses it before connecting.
	database := &postgrestest.Database{}
	owned.Store(database, fixtureOwnership{marker: "m", schemas: createdSchemas(before, after)})
	t.Cleanup(func() { owned.Delete(database) })
	if _, err := IdentitytestReset(t, t.Context(), database, IdentitytestResetRequest{Namespace: "legacy_ns"}); !errors.Is(err, ErrNamespace) {
		t.Fatal("a schema that existed before Setup was accepted", err)
	}
}
