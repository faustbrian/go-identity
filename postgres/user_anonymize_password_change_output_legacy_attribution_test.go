package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func passwordChangeOutputLegacyAttributionHistory(t *testing.T) historicalPhoneRetirementHistorySource {
	t.Helper()
	history, err := (UserAnonymizePasswordChangeOutputAttributionMigrationSource{
		Base: passwordChangeOutputAttributionHistory(t), Version: 26, IndexVersion: 27,
	}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return historicalPhoneRetirementHistorySource(history)
}

func TestUserAnonymizePasswordChangeOutputLegacyAttributionMigrationPreservesHistory(t *testing.T) {
	base := passwordChangeOutputLegacyAttributionHistory(t)
	source := UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource{Base: base, Version: 28}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(base)+1 || !slices.Equal(history[:len(base)], base) {
		t.Fatal("legacy compatibility rewrote the published attribution or retention history", err)
	}
	step := history[len(base)]
	if step.Version() != 28 || step.Name() != "identity_password_change_output_legacy_attribution" ||
		step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("legacy compatibility lost its separate opt-in forward-only identity")
	}
}

func TestUserAnonymizePasswordChangeOutputLegacyAttributionMigrationRejectsUnqualifiedHistory(t *testing.T) {
	base := passwordChangeOutputLegacyAttributionHistory(t)
	for _, source := range []UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource{
		{}, {Base: base}, {Base: base, Version: 27}, {Base: base, Version: migrations.Version(math.MaxInt64) + 1},
	} {
		if got, err := source.Load(t.Context()); got != nil || err == nil {
			t.Fatal("unqualified legacy compatibility produced executable history")
		}
	}
	for _, name := range []string{"identity_password_change_output_attribution", "identity_password_change_live_output_subject_index", "identity_password_change_output_retention"} {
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
				for _, selected := range []historicalPhoneRetirementHistorySource{changed, append(slices.Clone(base[:i]), base[i+1:]...)} {
					got, err := (UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource{Base: selected, Version: 28}).Load(t.Context())
					if got != nil || err == nil {
						t.Fatal("missing or substituted published guard produced legacy compatibility")
					}
				}
				return
			}
			t.Fatal("fixture omitted required native predecessor")
		})
	}
	source := UserAnonymizePasswordChangeOutputLegacyAttributionMigrationSource{Base: base, Version: 28}
	if got, err := source.Load(nil); got != nil || err == nil {
		t.Fatal("nil context returned legacy compatibility history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled allocation returned legacy compatibility history", err)
	}
}

func TestUserAnonymizePasswordChangeOutputLegacyAttributionRejectsUnboundedWork(t *testing.T) {
	bounded, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, ctx := range []context.Context{nil, context.WithoutCancel(t.Context()), bounded} {
		got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(ctx, nil, UserAnonymizeCascadeScope{}, "", UserAnonymizePasswordChangeOutputSelection{})
		if got != 0 || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("unbounded or absent transaction reached legacy custody", err)
		}
	}
	cancel()
	if got, err := StageUserAnonymizePasswordChangeOutputLegacyAttribution(bounded, nil, UserAnonymizeCascadeScope{}, "", UserAnonymizePasswordChangeOutputSelection{}); got != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled legacy work reached custody", err)
	}
}
