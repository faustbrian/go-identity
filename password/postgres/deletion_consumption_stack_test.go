package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// legacyDeletionConsumption is the earlier text-replacement implementation,
// kept as the oracle that already installed histories stay byte-identical.
func legacyDeletionConsumption(t *testing.T, base migrations.Source) []migrations.Migration {
	t.Helper()
	history, err := UserAnonymizeConsumptionMigrationSource{Base: base, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 50}.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := len(history) - 3; i < len(history); i++ {
		step := history[i]
		sql := strings.ReplaceAll(step.UpSQL(), "identity.user.anonymize", "identity.deletion.request")
		sql = strings.ReplaceAll(sql, "user_anonymize", "identity_deletion")
		updated, err := migrations.NewMigration(step.Version(), strings.ReplaceAll(step.Name(), "user_anonymize", "identity_deletion"), step.TransactionMode(), sql, "")
		if err != nil {
			t.Fatal(err)
		}
		history[i] = updated
	}
	return history
}

func richPasswordHistory() migrations.Source {
	var rich migrations.Source = ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 10}
	rich = PhoneReauthenticationMigrationSource{Base: rich, Version: 11}
	rich = PhoneRemovalReauthenticationMigrationSource{Base: rich, Version: 12}
	rich = PhoneChangeReauthenticationMigrationSource{Base: rich, Version: 13}
	rich = OrganizationLifecycleReauthenticationMigrationSource{Base: rich, Version: 14}
	rich = AnonymousUpgradeReauthenticationMigrationSource{Base: rich, Version: 15}
	rich = PasskeyReauthenticationMigrationSource{Base: rich, Version: 16}
	rich = PasskeyManagementReauthenticationMigrationSource{Base: rich, Version: 17}
	rich = PasskeyDeletionReauthenticationMigrationSource{Base: rich, Version: 18}
	return AccountUnlinkReauthenticationMigrationSource{Base: rich, Version: 19}
}

func TestDeletionConsumptionStaysByteIdenticalWithoutAnonymization(t *testing.T) {
	for name, base := range map[string]migrations.Source{"minimal": MigrationSource{}, "rich": richPasswordHistory()} {
		got, err := DeletionConsumptionMigrationSource{Base: base, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 50}.Load(t.Context())
		if err != nil {
			t.Fatal(name, err)
		}
		want := legacyDeletionConsumption(t, base)
		if len(got) != len(want) {
			t.Fatal(name, "history length changed")
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatal(name, "installed deletion history changed at", want[i].Name())
			}
		}
	}
}

func TestDeletionConsumptionStacksOnAnonymization(t *testing.T) {
	anonymize := UserAnonymizeConsumptionMigrationSource{Base: richPasswordHistory(), AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	stacked, err := DeletionConsumptionMigrationSource{Base: anonymize, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}.Load(t.Context())
	if err != nil {
		t.Fatal("deletion after anonymization", err)
	}
	add := stacked[len(stacked)-3].UpSQL()
	if !strings.Contains(add, "'identity.deletion.request','identity.user.anonymize',") || strings.Count(add, "identity.deletion.request") < 2 {
		t.Fatal("deletion dropped the anonymization purpose or did not add its own", add)
	}
	// The reverse order stacks too.
	deletion := DeletionConsumptionMigrationSource{Base: richPasswordHistory(), AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	reverse, err := UserAnonymizeConsumptionMigrationSource{Base: deletion, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}.Load(t.Context())
	if err != nil {
		t.Fatal("anonymization after deletion", err)
	}
	if add := reverse[len(reverse)-3].UpSQL(); !strings.Contains(add, "'identity.user.anonymize','identity.deletion.request',") {
		t.Fatal("anonymization dropped the deletion purpose", add)
	}
}

type editedHistory struct {
	base migrations.Source
	edit func([]migrations.Migration) []migrations.Migration
}

func (e editedHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := e.base.Load(ctx)
	if err != nil {
		return nil, err
	}
	return e.edit(history), nil
}

func TestDeletionConsumptionRefusesUnauthenticatedStacks(t *testing.T) {
	anonymize := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	deletion := DeletionConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}
	for name, base := range map[string]migrations.Source{
		"tampered cutover": editedHistory{anonymize, func(h []migrations.Migration) []migrations.Migration {
			last := h[len(h)-1]
			changed, _ := migrations.NewMigration(last.Version(), last.Name(), last.TransactionMode(), strings.Replace(last.UpSQL(), "55000", "55001", 1), "")
			h[len(h)-1] = changed
			return h
		}},
		"partial suffix": editedHistory{anonymize, func(h []migrations.Migration) []migrations.Migration { return h[:len(h)-1] }},
		"deletion twice": deletion,
	} {
		if _, err := (DeletionConsumptionMigrationSource{Base: base, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}).Load(t.Context()); err == nil {
			t.Fatal(name, "accepted")
		}
	}
}

// The anonymization history is pinned to the checksums the previous
// implementation produced, so installed histories never change.
func TestUserAnonymizeConsumptionMatchesItsInstalledChecksums(t *testing.T) {
	want := map[string][3]string{
		"minimal": {"fc55da5aeb5d2133fbd8728acb4cf96186b96979602a931fe2f24521a5d82342", "f62838edc3182fb92256d429054e7ffa9079b1e19405c94840570a1a09257bb4", "14517ae38d48ff1f66e473ef4e3ff4b8e2dcfd151c632b6cece060818853782c"},
		"rich":    {"17bee946820ed6b3a25a0ad3157c1819bd78ccc58571f5419c897755abacebaf", "f62838edc3182fb92256d429054e7ffa9079b1e19405c94840570a1a09257bb4", "df0c7bc737f6c357f531449134da96df4552b6c766b775d2ac15b8a1b3116d95"},
	}
	for name, base := range map[string]migrations.Source{"minimal": MigrationSource{}, "rich": richPasswordHistory()} {
		history, err := UserAnonymizeConsumptionMigrationSource{Base: base, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 50}.Load(t.Context())
		if err != nil {
			t.Fatal(name, err)
		}
		for i, step := range history[len(history)-3:] {
			sum := sha256.Sum256([]byte(step.UpSQL()))
			if hex.EncodeToString(sum[:]) != want[name][i] {
				t.Fatal(name, step.Name(), "changed its installed checksum")
			}
		}
	}
}

// A native consumption step after another profile's suffix would replace
// the predicate that suffix installed, so it is refused.
func TestConsumptionRefusesANativePredecessorAfterAStackedSuffix(t *testing.T) {
	anonymized, err := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	native, err := migrations.NewMigration(43, "identity_password_passkey_deletion_reauthentication_consumption", migrations.TransactionModeDefault, passkeyDeletionReauthenticationSQL, "")
	if err != nil {
		t.Fatal(err)
	}
	history := fixedPasswordHistory(append(anonymized, native))
	if _, err := (DeletionConsumptionMigrationSource{Base: history, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}).Load(t.Context()); !errors.Is(err, password.ErrPasswordWork) {
		t.Fatalf("deletion accepted a native consumption step after the anonymization suffix: %v", err)
	}
	if _, err := (DeletionConsumptionMigrationSource{Base: fixedPasswordHistory(anonymized), AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}).Load(t.Context()); err != nil {
		t.Fatalf("deletion refused the anonymization suffix as the last consumption step: %v", err)
	}
}
