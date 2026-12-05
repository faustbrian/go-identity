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

func TestUserAnonymizeAccountMemberMigrationOwnsOneConcurrentForwardIndex(t *testing.T) {
	source := UserAnonymizeAccountMemberMigrationSource{Schema: "session_store", Version: 140}
	var selected migrations.Source = source
	history, err := selected.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("account-member subject lookup requires one forward index migration", err)
	}
	step := history[0]
	if step.Version() != 140 || step.Name() != "identity_session_account_subject_order" || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
		t.Fatal("index changed its permanent identity, nontransactional execution or forward-only contract")
	}
	const want = `CREATE INDEX CONCURRENTLY session_account_subject_order ON "session_store".session_account_members(tenant_id,user_id,container_id);`
	if step.UpSQL() != want {
		t.Fatal("migration must only build the canonical tenant/user/container index concurrently", step.UpSQL())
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

func TestUserAnonymizeAccountMemberMigrationRejectsInvalidInput(t *testing.T) {
	for name, source := range map[string]UserAnonymizeAccountMemberMigrationSource{
		"zero":              {},
		"missing schema":    {Version: 140},
		"public schema":     {Schema: "public", Version: 140},
		"identity schema":   {Schema: "identity", Version: 140},
		"reserved schema":   {Schema: "pg_sessions", Version: 140},
		"qualified schema":  {Schema: "session.store", Version: 140},
		"uppercase schema":  {Schema: "SessionStore", Version: 140},
		"numeric schema":    {Schema: "1sessions", Version: 140},
		"long schema":       {Schema: strings.Repeat("s", 64), Version: 140},
		"zero version":      {Schema: "session_store"},
		"oversized version": {Schema: "session_store", Version: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "session_user_anonymize_account_member_migration" || history != nil {
				t.Fatal("invalid index allocation produced history or lost its error classification", err)
			}
		})
	}
	for _, source := range []UserAnonymizeAccountMemberMigrationSource{
		{Schema: "s", Version: 1},
		{Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64)},
	} {
		if history, err := source.Load(t.Context()); err != nil || len(history) != 1 || history[0].Version() != source.Version {
			t.Fatal("valid schema/version boundary rejected", err)
		}
	}
	source := UserAnonymizeAccountMemberMigrationSource{Schema: "session_store", Version: 140}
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
