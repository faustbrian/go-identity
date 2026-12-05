package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeOrganizationSelectionSubjectMigrationOwnsOneConcurrentForwardIndex(t *testing.T) {
	source := UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: "session_store", Version: 170}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("organization-selection subject lookup requires one forward index migration", err)
	}
	step := history[0]
	if step.Version() != 170 || step.Name() != "identity_session_organization_selections_subject_order" || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
		t.Fatal("index changed its permanent identity, nontransactional execution or forward-only contract")
	}
	const want = `CREATE INDEX CONCURRENTLY organization_selections_subject_order ON "session_store".organization_selections(tenant_id,user_id,command_id) WHERE source_record IS NOT NULL;`
	if step.UpSQL() != want {
		t.Fatal("migration must only build the canonical retained-snapshot subject index concurrently", step.UpSQL())
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0] != step {
		t.Fatal("index history is not immutable", err)
	}
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 1 || reloaded[0] != step {
		t.Fatal("index history aliases caller-owned storage", err)
	}
}

func TestUserAnonymizeOrganizationSelectionSubjectMigrationRejectsInvalidInput(t *testing.T) {
	for name, source := range map[string]UserAnonymizeOrganizationSelectionSubjectMigrationSource{
		"zero":              {},
		"missing schema":    {Version: 170},
		"public schema":     {Schema: "public", Version: 170},
		"identity schema":   {Schema: "identity", Version: 170},
		"catalog schema":    {Schema: "information_schema", Version: 170},
		"reserved schema":   {Schema: "pg_sessions", Version: 170},
		"qualified schema":  {Schema: "session.store", Version: 170},
		"uppercase schema":  {Schema: "SessionStore", Version: 170},
		"numeric schema":    {Schema: "1sessions", Version: 170},
		"injected schema":   {Schema: `sessions";DROP SCHEMA identity;--`, Version: 170},
		"long schema":       {Schema: strings.Repeat("s", 64), Version: 170},
		"zero version":      {Schema: "session_store"},
		"oversized version": {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_user_anonymize_organization_selection_subject_migration" || history != nil {
				t.Fatal("invalid index allocation produced history or lost its error classification", err)
			}
		})
	}
	for _, source := range []UserAnonymizeOrganizationSelectionSubjectMigrationSource{
		{Schema: "s", Version: 1},
		{Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64)},
	} {
		if history, err := source.Load(t.Context()); err != nil || len(history) != 1 || history[0].Version() != source.Version {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: "session_store", Version: 170}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context admitted")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	deadline, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	for _, ctx := range []context.Context{cancelled, deadline} {
		if history, err := source.Load(ctx); !errors.Is(err, ctx.Err()) || history != nil {
			t.Fatal("cancelled or expired context produced history or lost its cause", err)
		}
	}
}
