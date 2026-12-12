package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeReauthenticationRecordMigrationRetainsNativeHistory(t *testing.T) {
	consumption := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 60, ValidateVersion: 61, CutoverVersion: 62}
	signin := UserAnonymizeSigninRecordMigrationSource{Base: consumption, AddVersion: 70, ValidateVersion: 71, CutoverVersion: 72}
	primary := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: signin, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
	origins := UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: primary, Version: 83}
	for _, base := range []migrations.Source{MigrationSource{}, consumption, signin, primary, origins} {
		before, err := base.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizeReauthenticationRecordMigrationSource{Base: base, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != len(before)+3 || !slices.Equal(history[:len(before)], before) {
			t.Fatal("reauthentication disposition changed committed native history", err)
		}
		for i, version := range []migrations.Version{90, 91, 92} {
			phase := history[len(before)+i]
			if phase.Version() != version || phase.TransactionMode() != migrations.TransactionModeDefault || phase.DownSQL() != "" {
				t.Fatal("native disposition lost its separately committed forward-only phases")
			}
		}
		again, err := source.Load(t.Context())
		if err != nil || !slices.Equal(history, again) {
			t.Fatal("native migration replay changed its permanent identity", err)
		}
		history[0] = migrations.Migration{}
		unchanged, err := base.Load(t.Context())
		if err != nil || !slices.Equal(before, unchanged) {
			t.Fatal("returned migration history aliased its predecessor", err)
		}
	}
}

func TestUserAnonymizeReauthenticationRecordMigrationRejectsPartialAndChangedHistory(t *testing.T) {
	base, err := (MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	signin, err := (UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 70, ValidateVersion: 71, CutoverVersion: 72}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	primary, err := (UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changed := slices.Clone(primary)
	phase := changed[len(changed)-2]
	changed[len(changed)-2], err = migrations.NewMigration(phase.Version(), phase.Name(), phase.TransactionMode(), phase.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeReauthenticationRecordMigrationSource{Base: MigrationSource{}, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92}
	for _, history := range [][]migrations.Migration{nil, base[:len(base)-1], signin[:len(signin)-1], primary[:len(primary)-1], changed} {
		selected := valid
		selected.Base = userAnonymizeMaterialHistory(history)
		if got, err := selected.Load(t.Context()); got != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("partial or changed native history returned executable phases", err)
		}
	}
	for _, source := range []UserAnonymizeReauthenticationRecordMigrationSource{
		{AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92},
		{Base: mfaPrimaryRecordMigrationTestSource(nil), AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92},
		{Base: MigrationSource{}, ValidateVersion: 91, CutoverVersion: 92},
		{Base: MigrationSource{}, AddVersion: 8, ValidateVersion: 91, CutoverVersion: 92},
		{Base: MigrationSource{}, AddVersion: 90, ValidateVersion: 90, CutoverVersion: 92},
		{Base: MigrationSource{}, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 91},
		{Base: MigrationSource{}, AddVersion: 90, ValidateVersion: 91, CutoverVersion: migrations.Version(math.MaxInt64) + 1},
		{Base: valid, AddVersion: 95, ValidateVersion: 96, CutoverVersion: 97},
	} {
		if got, err := source.Load(t.Context()); got != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("invalid or duplicate disposition history returned executable phases", err)
		}
	}
}

func TestUserAnonymizeReauthenticationRecordMigrationPreservesCancellationAndBaseErrors(t *testing.T) {
	source := UserAnonymizeReauthenticationRecordMigrationSource{Base: MigrationSource{}, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92}
	if got, err := source.Load(nil); got != nil || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context returned executable history", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(canceled); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation returned executable or misclassified history", err)
	}
	failure := errors.New("native predecessor unavailable")
	source.Base = mfaPrimaryRecordMigrationTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, failure })
	if got, err := source.Load(t.Context()); got != nil || !errors.Is(err, failure) {
		t.Fatal("base failure lost classification", err)
	}
}
