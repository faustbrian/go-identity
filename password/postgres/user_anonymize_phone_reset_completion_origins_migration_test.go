package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePhoneResetCompletionOriginsMigration(t *testing.T) {
	ctx := t.Context()
	phone := PhonePasswordResetMigrationSource{Base: MigrationSource{}, Version: 30}
	consumption := UserAnonymizeConsumptionMigrationSource{Base: phone, AddVersion: 31, ValidateVersion: 32, CutoverVersion: 33}
	material := UserAnonymizeMaterialMigrationSource{Base: consumption, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	change := UserAnonymizePasswordChangeOriginsMigrationSource{Base: material, Version: 45}
	for _, base := range []migrations.Source{
		phone, material, change,
		UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: phone, Version: 46},
		UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: change, Version: 46},
	} {
		before, err := base.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: base, Version: 50}
		history, err := source.Load(ctx)
		if err != nil || len(history) != len(before)+1 || !reflect.DeepEqual(before, history[:len(before)]) {
			t.Fatal("phone index replaced authentic installed ledger bytes", err)
		}
		last := history[len(before)]
		if last.Version() != 50 || last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" || last.UpSQL() != userAnonymizePhoneResetCompletionOriginsIndexSQL {
			t.Fatal("phone index lost its concurrent forward-only migration contract")
		}
		again, err := source.Load(ctx)
		if err != nil || !reflect.DeepEqual(history, again) {
			t.Fatal("phone index history changed on replay", err)
		}
		history[0] = migrations.Migration{}
		unchanged, err := base.Load(ctx)
		if err != nil || !reflect.DeepEqual(before, unchanged) {
			t.Fatal("returned phone index history aliases predecessor storage", err)
		}
	}
	phoneHistory, err := phone.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := (UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: change, Version: 46}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	makeStep := func(version migrations.Version, name string, mode migrations.TransactionMode, sql string) migrations.Migration {
		t.Helper()
		step, err := migrations.NewMigration(version, name, mode, sql, "")
		if err != nil {
			t.Fatal(err)
		}
		return step
	}
	changedPhone := append([]migrations.Migration(nil), phoneHistory...)
	changedPhone[len(changedPhone)-1] = makeStep(30, "identity_password_phone_reset_material_effects", migrations.TransactionModeDefault, "SELECT 1;")
	forgedEmail := append([]migrations.Migration(nil), combined...)
	forgedEmail[len(forgedEmail)-1] = makeStep(46, "identity_password_user_anonymize_reset_completion_origins_index", migrations.TransactionModeNone, "SELECT 1;")
	transactionalEmail := append([]migrations.Migration(nil), combined...)
	transactionalEmail[len(transactionalEmail)-1] = makeStep(46, "identity_password_user_anonymize_reset_completion_origins_index", migrations.TransactionModeDefault, userAnonymizePasswordResetCompletionOriginsIndexSQL)
	unselected := UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: UserAnonymizePasswordChangeOriginsMigrationSource{Base: MigrationSource{}, Version: 45}, Version: 46}
	for _, base := range []migrations.Source{
		nil, userAnonymizeMigrationHistory(nil), MigrationSource{}, unselected,
		userAnonymizeMaterialHistory(phoneHistory[:len(phoneHistory)-1]),
		userAnonymizeMaterialHistory(combined[:len(combined)-4]),
		userAnonymizeMaterialHistory(changedPhone), userAnonymizeMaterialHistory(forgedEmail),
		userAnonymizeMaterialHistory(transactionalEmail),
		userAnonymizeMaterialHistory(append(combined, makeStep(47, "unknown_phone_origin_suffix", migrations.TransactionModeDefault, "SELECT 1;"))),
	} {
		if got, err := (UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: base, Version: 50}).Load(ctx); err == nil || got != nil {
			t.Fatal("unknown, altered or phone-unselected predecessor was adopted")
		}
	}
	for _, version := range []migrations.Version{0, 30, migrations.Version(math.MaxInt64) + 1} {
		if got, err := (UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: phone, Version: version}).Load(ctx); err == nil || got != nil {
			t.Fatal("invalid phone index version returned history")
		}
	}
	valid := UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: phone, Version: 50}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := valid.Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("phone index history swallowed cancellation", err)
	}
	if got, err := valid.Load(nil); err == nil || got != nil {
		t.Fatal("nil context returned phone index history")
	}
	sourceFailure := errors.New("native phone predecessor unavailable")
	valid.Base = userAnonymizeMigrationHistory(func(context.Context) ([]migrations.Migration, error) { return phoneHistory, sourceFailure })
	if got, err := valid.Load(ctx); !errors.Is(err, sourceFailure) || got != nil {
		t.Fatal("phone predecessor failure was hidden", err)
	}
}
