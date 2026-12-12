package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeSigninRecordOriginsMigration(t *testing.T) {
	ctx := t.Context()
	username := UsernameSigninMigrationSource{Base: MigrationSource{}, Version: 10}
	phone := PhonePasswordSigninMigrationSource{Base: username, Version: 11, UsernameSignin: true}
	consumption := UserAnonymizeConsumptionMigrationSource{Base: phone, AddVersion: 20, ValidateVersion: 21, CutoverVersion: 22}
	material := UserAnonymizeMaterialMigrationSource{Base: consumption, AddVersion: 30, ValidateVersion: 31, CutoverVersion: 32}
	change := UserAnonymizePasswordChangeOriginsMigrationSource{Base: material, Version: 40}
	reset := UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: change, Version: 41}
	phoneReset := PhonePasswordResetMigrationSource{Base: phone, Version: 12}
	phoneResetOrigins := UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: phoneReset, Version: 42}
	for _, base := range []migrations.Source{MigrationSource{}, username, phone,
		PhonePasswordSigninMigrationSource{Base: MigrationSource{}, Version: 10},
		consumption, material, change, reset, phoneResetOrigins,
	} {
		before, err := base.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizeSigninRecordOriginsMigrationSource{Base: base, Version: 50}
		history, err := source.Load(ctx)
		if err != nil || len(history) != len(before)+1 || !reflect.DeepEqual(before, history[:len(before)]) {
			t.Fatal("index migration replaced authentic living signin history", err)
		}
		last := history[len(before)]
		if last.Version() != 50 || last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" {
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
	changed[4], err = migrations.NewMigration(5, canonical[4].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	partial, err := material.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := migrations.NewMigration(45, "unrecognized_signin_disposal", migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []UserAnonymizeSigninRecordOriginsMigrationSource{
		{}, {Base: MigrationSource{}, Version: 8}, {Base: MigrationSource{}, Version: migrations.Version(math.MaxInt64) + 1},
		{Base: static(changed), Version: 50}, {Base: static(canonical[:1]), Version: 50},
		{Base: static(partial[:len(partial)-1]), Version: 50},
		{Base: static(append(append([]migrations.Migration(nil), canonical...), unknown)), Version: 50},
	} {
		if got, err := source.Load(ctx); err == nil || got != nil {
			t.Fatal("invalid native index history was adopted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := (UserAnonymizeSigninRecordOriginsMigrationSource{Base: MigrationSource{}, Version: 50}).Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("index history swallowed cancellation", err)
	}
}
