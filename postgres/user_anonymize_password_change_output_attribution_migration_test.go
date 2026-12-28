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

func passwordChangeOutputAttributionHistory(t *testing.T) historicalPhoneRetirementHistorySource {
	t.Helper()
	history, err := (UserAnonymizePasswordChangeOutputRetentionMigrationSource{
		Base: passwordChangeOutputRetentionHistory(t), Version: 25,
	}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return historicalPhoneRetirementHistorySource(history)
}

func TestUserAnonymizePasswordChangeOutputAttributionMigrationPreservesHistory(t *testing.T) {
	base := passwordChangeOutputAttributionHistory(t)
	source := UserAnonymizePasswordChangeOutputAttributionMigrationSource{Base: base, Version: 26, IndexVersion: 27}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(base)+2 || !slices.Equal(history[:len(base)], base) {
		t.Fatal("output attribution rewrote selected custody or retention history", err)
	}
	for i, want := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
	}{
		{26, "identity_password_change_output_attribution", migrations.TransactionModeDefault},
		{27, "identity_password_change_live_output_subject_index", migrations.TransactionModeNone},
	} {
		step := history[len(base)+i]
		if step.Version() != want.version || step.Name() != want.name || step.TransactionMode() != want.mode || step.DownSQL() != "" {
			t.Fatal("attribution expansion and concurrent index lost separate forward-only identities")
		}
	}
	extra, err := migrations.NewMigration(26, "selected_unrelated_profile", migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	selected := append(slices.Clone(base), extra)
	source.Base, source.Version, source.IndexVersion = selected, 27, 28
	history, err = source.Load(t.Context())
	if err != nil || len(history) != len(selected)+2 || !slices.Equal(history[:len(selected)], selected) {
		t.Fatal("output attribution replaced an independently selected profile", err)
	}
}

func TestUserAnonymizePasswordChangeOutputAttributionMigrationRejectsUnqualifiedHistory(t *testing.T) {
	base := passwordChangeOutputAttributionHistory(t)
	for _, source := range []UserAnonymizePasswordChangeOutputAttributionMigrationSource{
		{}, {Base: base}, {Base: base, Version: 25, IndexVersion: 26},
		{Base: base, Version: 26, IndexVersion: 26},
		{Base: base, Version: 26, IndexVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		got, err := source.Load(t.Context())
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if got != nil || !ok || invalid.Field != "user_anonymize_password_change_output_attribution_migration" {
			t.Fatal("unqualified attribution allocation produced executable history", err)
		}
	}
	for _, name := range []string{
		"identity_request_keys", "identity_request_key_preparation", "identity_command_preparation",
		"identity_user_anonymize_fence", "identity_password_change_output_disposition_composing",
		"identity_password_change_output_retention",
	} {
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
				for _, selected := range []historicalPhoneRetirementHistorySource{
					changed, append(slices.Clone(base[:i]), base[i+1:]...),
				} {
					got, err := (UserAnonymizePasswordChangeOutputAttributionMigrationSource{Base: selected, Version: 26, IndexVersion: 27}).Load(t.Context())
					if got != nil || err == nil {
						t.Fatal("missing or substituted custody prerequisite produced attribution history")
					}
				}
				return
			}
			t.Fatal("fixture omitted required native prerequisite")
		})
	}
	source := UserAnonymizePasswordChangeOutputAttributionMigrationSource{Base: base, Version: 26, IndexVersion: 27}
	if got, err := source.Load(nil); got != nil || err == nil {
		t.Fatal("nil context returned attribution history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled allocation returned attribution history", err)
	}
}
