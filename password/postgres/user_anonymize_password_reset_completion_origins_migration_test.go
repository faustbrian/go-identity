package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasswordResetCompletionOriginsMigration(t *testing.T) {
	ctx := t.Context()
	phone := PhonePasswordResetMigrationSource{Base: MigrationSource{}, Version: 30}
	consumption := UserAnonymizeConsumptionMigrationSource{Base: phone, AddVersion: 31, ValidateVersion: 32, CutoverVersion: 33}
	material := UserAnonymizeMaterialMigrationSource{Base: consumption, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	for _, base := range []migrations.Source{
		MigrationSource{},
		UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42},
		UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42},
		PhonePasswordResetMigrationSource{Base: MigrationSource{}, Version: 30},
		UserAnonymizePasswordChangeOriginsMigrationSource{Base: MigrationSource{}, Version: 45},
		UserAnonymizePasswordChangeOriginsMigrationSource{Base: material, Version: 45},
	} {
		before, err := base.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: base, Version: 50}
		history, err := source.Load(ctx)
		if err != nil || len(history) != len(before)+1 || !reflect.DeepEqual(before, history[:len(before)]) {
			t.Fatal("index migration replaced authentic native history", err)
		}
		last := history[len(before)]
		if last.Version() != 50 || last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" || last.UpSQL() != userAnonymizePasswordResetCompletionOriginsIndexSQL {
			t.Fatal("index build lost its nontransactional forward-only contract")
		}
		again, err := source.Load(ctx)
		if err != nil || !reflect.DeepEqual(history, again) {
			t.Fatal("index history changed on replay", err)
		}
		history[0] = migrations.Migration{}
		unchanged, err := base.Load(ctx)
		if err != nil || !reflect.DeepEqual(before, unchanged) {
			t.Fatal("history aliases predecessor storage", err)
		}
	}
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	static := func(history []migrations.Migration) migrations.Source {
		return userAnonymizeMigrationHistory(func(context.Context) ([]migrations.Migration, error) { return history, nil })
	}
	changed := append([]migrations.Migration(nil), canonical...)
	changed[1], err = migrations.NewMigration(2, canonical[1].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	partial, err := (UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changeHistory, err := (UserAnonymizePasswordChangeOriginsMigrationSource{Base: MigrationSource{}, Version: 45}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	forgedChange := append([]migrations.Migration(nil), changeHistory...)
	forgedChange[len(forgedChange)-1], err = migrations.NewMigration(45, changeHistory[len(changeHistory)-1].Name(), migrations.TransactionModeNone, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	transactionalChange := append([]migrations.Migration(nil), changeHistory...)
	transactionalChange[len(transactionalChange)-1], err = migrations.NewMigration(45, changeHistory[len(changeHistory)-1].Name(), migrations.TransactionModeDefault, userAnonymizePasswordChangeOriginsIndexSQL, "")
	if err != nil {
		t.Fatal(err)
	}
	unordered := append([]migrations.Migration(nil), canonical...)
	unordered[6], unordered[7] = unordered[7], unordered[6]
	unknown, err := migrations.NewMigration(46, "unknown_password_origin_suffix", migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []UserAnonymizePasswordResetCompletionOriginsMigrationSource{
		{}, {Base: MigrationSource{}, Version: 8}, {Base: static(changed), Version: 50},
		{Base: static(canonical[:1]), Version: 50}, {Base: static(partial[:len(partial)-1]), Version: 50},
		{Base: userAnonymizeMigrationHistory(nil), Version: 50},
		{Base: static(forgedChange), Version: 50}, {Base: static(transactionalChange), Version: 50},
		{Base: static(unordered), Version: 50}, {Base: static(changeHistory), Version: 45},
		{Base: static(append(changeHistory, unknown)), Version: 50},
		{Base: MigrationSource{}, Version: migrations.Version(math.MaxInt64) + 1},
	} {
		if got, err := source.Load(ctx); err == nil || got != nil {
			t.Fatal("invalid native index history was adopted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := (UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: MigrationSource{}, Version: 50}).Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("index history swallowed cancellation", err)
	}
	valid := UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: MigrationSource{}, Version: 50}
	if got, err := valid.Load(nil); err == nil || got != nil {
		t.Fatal("nil context returned index history")
	}
	sourceFailure := errors.New("native predecessor unavailable")
	valid.Base = userAnonymizeMigrationHistory(func(context.Context) ([]migrations.Migration, error) { return canonical, sourceFailure })
	if got, err := valid.Load(ctx); !errors.Is(err, sourceFailure) || got != nil {
		t.Fatal("native predecessor failure was hidden", err)
	}
}
