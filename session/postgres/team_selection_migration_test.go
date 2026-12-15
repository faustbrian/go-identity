package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTeamSelectionMigrationOwnsForwardOnlySchemaAndVersion(t *testing.T) {
	source := TeamSelectionMigrationSource{Schema: "session_store", Version: 160}
	history, err := source.Load(context.Background())
	if err != nil || len(history) != 1 {
		t.Fatal("load team preference migration", err)
	}
	step := history[0]
	if step.Version() != 160 || step.Name() != "identity_session_team_selections" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("team preference migration changed forward atomic allocation")
	}
	const expected = `SET LOCAL lock_timeout = '5s';
CREATE TABLE "session_store".team_selections(
 tenant_id "session_store".scope_id NOT NULL,
 session_id "session_store".scope_id NOT NULL,
 session_version "session_store".version NOT NULL,
 preference_version "session_store".version NOT NULL,
 organization_id "session_store".scope_id,
 team_id "session_store".scope_id,
 CONSTRAINT team_selections_pkey PRIMARY KEY(tenant_id,session_id),
 CONSTRAINT team_selections_dimensions_v1 CHECK((organization_id IS NULL)=(team_id IS NULL)),
 CONSTRAINT team_selections_session_v1 FOREIGN KEY(tenant_id,session_id)
  REFERENCES "session_store".sessions(tenant_id,session_id) ON DELETE CASCADE
);`
	if step.UpSQL() != expected {
		t.Fatal("team preference migration changed its empty scoped sidecar contract")
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(context.Background())
	if err != nil || len(reloaded) != 1 || reloaded[0] != step {
		t.Fatal("migration history aliases caller memory", err)
	}
	boundary, err := (TeamSelectionMigrationSource{Schema: strings.Repeat("a", 63), Version: migrations.Version(math.MaxInt64)}).Load(context.Background())
	if err != nil || len(boundary) != 1 || boundary[0].Version() != migrations.Version(math.MaxInt64) {
		t.Fatal("valid schema/version boundary rejected", err)
	}
}

func TestTeamSelectionMigrationRejectsInvalidScopeAndPreservesCancellation(t *testing.T) {
	for _, schema := range []string{"", "public", "identity", "information_schema", "pg_invalid", "1invalid", "Uppercase", "bad\";DROP SCHEMA identity", strings.Repeat("a", 64)} {
		t.Run("schema="+schema, func(t *testing.T) {
			assertInvalidTeamSelectionMigration(t, TeamSelectionMigrationSource{Schema: schema, Version: 160}, context.Background())
		})
	}
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1, ^migrations.Version(0)} {
		assertInvalidTeamSelectionMigration(t, TeamSelectionMigrationSource{Schema: "session_store", Version: version}, context.Background())
	}
	source := TeamSelectionMigrationSource{Schema: "session_store", Version: 160}
	assertInvalidTeamSelectionMigration(t, source, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("migration cancellation lost", err)
	}
}

func assertInvalidTeamSelectionMigration(t *testing.T, source TeamSelectionMigrationSource, ctx context.Context) {
	t.Helper()
	history, err := source.Load(ctx)
	var invalid identity.InvalidInputError
	if history != nil || !errors.As(err, &invalid) || invalid.Field != "session_team_selection_migration" {
		t.Fatal("unsafe team preference migration accepted", err)
	}
}
