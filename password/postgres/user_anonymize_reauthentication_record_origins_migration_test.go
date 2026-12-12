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

func TestUserAnonymizeReauthenticationRecordOriginsMigration(t *testing.T) {
	signin := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 60, ValidateVersion: 61, CutoverVersion: 62}
	primary := UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: UserAnonymizeMFAPrimaryRecordMigrationSource{Base: signin, AddVersion: 70, ValidateVersion: 71, CutoverVersion: 72}, Version: 73}
	for _, base := range []migrations.Source{MigrationSource{}, nativeOriginHistoryForTest(), signin, primary} {
		erasure := UserAnonymizeReauthenticationRecordMigrationSource{Base: base, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92}
		before, err := erasure.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: erasure, Version: 93}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != len(before)+1 || !slices.Equal(history[:len(before)], before) {
			t.Fatal("origin index replaced authenticated erasure history", err)
		}
		last := history[len(before)]
		if last.Version() != 93 || last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" {
			t.Fatal("origin index lost its concurrent forward-only migration contract")
		}
		again, err := source.Load(t.Context())
		if err != nil || !slices.Equal(history, again) {
			t.Fatal("origin index changed on replay", err)
		}
		history[0] = migrations.Migration{}
		unchanged, err := erasure.Load(t.Context())
		if err != nil || !slices.Equal(unchanged, before) {
			t.Fatal("origin history aliases its predecessor", err)
		}
	}
	erasure := UserAnonymizeReauthenticationRecordMigrationSource{Base: MigrationSource{}, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92}
	history, err := erasure.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changed := slices.Clone(history)
	phase := changed[len(changed)-2]
	changed[len(changed)-2], err = migrations.NewMigration(phase.Version(), phase.Name(), phase.TransactionMode(), phase.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []UserAnonymizeReauthenticationRecordOriginsMigrationSource{
		{}, {Base: MigrationSource{}, Version: 93}, {Base: erasure, Version: 92}, {Base: erasure, Version: migrations.Version(math.MaxInt64) + 1},
		{Base: userAnonymizeMaterialHistory(history[:len(history)-1]), Version: 93},
		{Base: userAnonymizeMaterialHistory(changed), Version: 93},
		{Base: userAnonymizeMaterialHistory(append([]migrations.Migration(nil), history[len(history)-3:]...)), Version: 93},
		{Base: UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: erasure, Version: 93}, Version: 94},
		{Base: mfaPrimaryRecordMigrationTestSource(nil), Version: 93},
	} {
		if got, err := source.Load(t.Context()); got != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("untrusted, partial or duplicate index predecessor returned executable history", err)
		}
	}
	source := UserAnonymizeReauthenticationRecordOriginsMigrationSource{Base: erasure, Version: 93}
	if got, err := source.Load(nil); got != nil || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context returned history", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(canceled); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("index migration swallowed cancellation", err)
	}
	failure := errors.New("predecessor unavailable")
	source.Base = mfaPrimaryRecordMigrationTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, failure })
	if got, err := source.Load(t.Context()); got != nil || !errors.Is(err, failure) {
		t.Fatal("index migration swallowed base failure", err)
	}
}

func nativeOriginHistoryForTest() migrations.Source {
	return UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
}
