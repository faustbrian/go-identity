package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func passwordChangeOutputRetentionHistory(t *testing.T) historicalPhoneRetirementHistorySource {
	t.Helper()
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: privacy, Version: 12}
	preparation := PreparationMigrationSource{Base: registration, Version: 13}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 14}
	counters := CounterPreparationMigrationSource{Base: admission, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: counters, Version: 16, ValidationVersion: 17}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 19}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 20}
	history, err := input.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{
		UserAnonymizeSignupOutputMigrationSource{Version: 21, ValidationVersion: 22},
		UserAnonymizePasswordChangeOutputMigrationSource{Version: 23, ValidationVersion: 24},
	} {
		next, err := source.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, next...)
	}
	return historicalPhoneRetirementHistorySource(history)
}

func TestUserAnonymizePasswordChangeOutputRetentionMigrationPreservesHistory(t *testing.T) {
	base := passwordChangeOutputRetentionHistory(t)
	source := UserAnonymizePasswordChangeOutputRetentionMigrationSource{Base: base, Version: 25}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(base)+1 || !slices.Equal(history[:len(base)], base) {
		t.Fatal("output retention barrier rewrote selected preparation or disposal history", err)
	}
	step := history[len(base)]
	if step.Version() != 25 || step.Name() != "identity_password_change_output_retention" || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("output retention barrier lost its independent forward-only identity")
	}
	// An unrelated selected profile remains byte-for-byte caller-owned history.
	extra, err := migrations.NewMigration(25, "selected_unrelated_profile", migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	source.Base, source.Version = append(slices.Clone(base), extra), 26
	history, err = source.Load(t.Context())
	if err != nil || len(history) != len(base)+2 || !slices.Equal(history[:len(base)+1], append(slices.Clone(base), extra)) {
		t.Fatal("output barrier replaced an independently selected profile", err)
	}
}

func TestUserAnonymizePasswordChangeOutputRetentionMigrationRejectsUnqualifiedHistory(t *testing.T) {
	base := passwordChangeOutputRetentionHistory(t)
	for _, invalid := range []UserAnonymizePasswordChangeOutputRetentionMigrationSource{
		{}, {Base: base}, {Base: base, Version: 24}, {Base: base, Version: migrations.Version(math.MaxInt64) + 1},
	} {
		got, err := invalid.Load(t.Context())
		input, ok := errors.AsType[identity.InvalidInputError](err)
		if got != nil || !ok || input.Field != "user_anonymize_password_change_output_retention_migration" {
			t.Fatal("unqualified retention allocation produced executable history", err)
		}
	}
	// Retention cannot silently adopt substituted mapping or disposition owners.
	for _, name := range []string{"identity_request_keys", "identity_request_key_preparation", "identity_command_preparation", "identity_command_preparation_admission", "identity_user_anonymize_fence", "identity_user_anonymize_fence_validate", "identity_password_change_output_disposition_composing", "identity_password_change_output_disposition_validate"} {
		t.Run(name, func(t *testing.T) {
			for i, old := range base {
				if old.Name() != name {
					continue
				}
				changed := slices.Clone(base)
				var err error
				changed[i], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), old.UpSQL()+"\nSELECT 1;", "")
				if err != nil {
					t.Fatal(err)
				}
				for _, history := range []historicalPhoneRetirementHistorySource{changed, append(slices.Clone(base[:i]), base[i+1:]...)} {
					got, err := (UserAnonymizePasswordChangeOutputRetentionMigrationSource{Base: history, Version: 25}).Load(t.Context())
					if got != nil || err == nil {
						t.Fatal("missing or substituted native prerequisite produced retention history")
					}
				}
				return
			}
			t.Fatal("fixture omitted required native prerequisite")
		})
	}
	source := UserAnonymizePasswordChangeOutputRetentionMigrationSource{Base: base, Version: 25}
	if got, err := source.Load(nil); got != nil || err == nil {
		t.Fatal("nil context returned retention history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled allocation returned retention history", err)
	}
}
