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

func TestUserAnonymizeMFAPrimaryOriginsMigration(t *testing.T) {
	ctx := t.Context()
	signin := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 77, ValidateVersion: 78, CutoverVersion: 79}
	for _, predecessor := range []migrations.Source{MigrationSource{}, signin} {
		base := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: predecessor, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
		existing, err := base.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: base, Version: 83}
		got, err := source.Load(ctx)
		if err != nil || len(got) != len(existing)+1 || !slices.Equal(got[:len(existing)], existing) {
			t.Fatal("index must preserve the complete selected native history", err)
		}
		const want = "CREATE INDEX CONCURRENTLY mfa_primary_records_user_anonymize_origins ON identity_password.mfa_primary_records(tenant_id,user_id,command_id) WHERE record IS NOT NULL;"
		step := got[len(existing)]
		if step.Version() != 83 || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" || step.UpSQL() != want {
			t.Fatal("index must be exact, concurrent and forward-only")
		}
		again, err := source.Load(ctx)
		if err != nil || !slices.Equal(got, again) {
			t.Fatal("reloading must preserve the exact migration identity", err)
		}
		got[0] = migrations.Migration{}
		if !slices.Equal(again[:len(existing)], existing) {
			t.Fatal("returned history must be independent of prior results")
		}
	}
}

func TestUserAnonymizeMFAPrimaryOriginsMigrationRejectsUnprovenHistory(t *testing.T) {
	ctx := t.Context()
	base := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
	history, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changed := slices.Clone(history)
	prior := changed[len(changed)-2]
	changed[len(changed)-2], err = migrations.NewMigration(prior.Version(), prior.Name(), prior.TransactionMode(), prior.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []UserAnonymizeMFAPrimaryOriginsMigrationSource{
		{Version: 83},
		{Base: mfaPrimaryRecordMigrationTestSource(nil), Version: 83},
		{Base: MigrationSource{}, Version: 83},
		{Base: userAnonymizeMaterialHistory(history[:len(history)-1]), Version: 83},
		{Base: userAnonymizeMaterialHistory(changed), Version: 83},
		{Base: base, Version: 82},
		{Base: base, Version: migrations.Version(math.MaxInt64) + 1},
		{Base: UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: base, Version: 83}, Version: 84},
	} {
		if got, err := source.Load(ctx); got != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("unproven or repeated history must not supply executable SQL", err)
		}
	}
	source := UserAnonymizeMFAPrimaryOriginsMigrationSource{Base: base, Version: 83}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := source.Load(canceled); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("source lost cancellation", err)
	}
}
