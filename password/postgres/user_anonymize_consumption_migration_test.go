package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type userAnonymizeMigrationHistory func(context.Context) ([]migrations.Migration, error)

func (s userAnonymizeMigrationHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}

func TestUserAnonymizeConsumptionMigration(t *testing.T) {
	ctx := context.Background()
	var rich migrations.Source = EmailReauthenticationMigrationSource{}
	rich = UsernameSigninMigrationSource{Base: rich, Version: 10}
	rich = UsernameMFAMigrationSource{Base: rich, Version: 11}
	rich = ActionReauthenticationMigrationSource{Base: rich, Version: 12}
	rich = PhoneReauthenticationMigrationSource{Base: rich, Version: 13}
	rich = PhoneRemovalReauthenticationMigrationSource{Base: rich, Version: 14}
	rich = PhoneChangeReauthenticationMigrationSource{Base: rich, Version: 15}
	rich = OrganizationLifecycleReauthenticationMigrationSource{Base: rich, Version: 16}
	rich = AnonymousUpgradeReauthenticationMigrationSource{Base: rich, Version: 17}
	rich = PasskeyReauthenticationMigrationSource{Base: rich, Version: 18}
	rich = PasskeyManagementReauthenticationMigrationSource{Base: rich, Version: 19}
	rich = PasskeyDeletionReauthenticationMigrationSource{Base: rich, Version: 20}
	rich = PhonePasswordSigninMigrationSource{Base: rich, Version: 21, UsernameSignin: true}
	rich = PhoneMFASigninMigrationSource{Base: rich, Version: 22, UsernameMFA: true}
	rich = PhonePasswordResetMigrationSource{Base: rich, Version: 23}
	rich = AccountUnlinkReauthenticationMigrationSource{Base: rich, Version: 24}

	for _, tc := range []struct {
		name string
		base migrations.Source
	}{
		{"minimal native", MigrationSource{}},
		{"rich optional native", rich},
		{"phone without username", PhoneMFASigninMigrationSource{Base: PhonePasswordSigninMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := tc.base.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			source := UserAnonymizeConsumptionMigrationSource{Base: tc.base, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 50}
			got, err := source.Load(ctx)
			if err != nil || len(got) != len(before)+3 {
				t.Fatal("three-phase forward migration unavailable", err)
			}
			if !reflect.DeepEqual(before, got[:len(before)]) {
				t.Fatal("installed native SQL, versions or checksums changed")
			}
			again, err := source.Load(ctx)
			if err != nil || !reflect.DeepEqual(got, again) {
				t.Fatal("source replay changed migration identity", err)
			}
			for i, version := range []migrations.Version{40, 45, 50} {
				step := got[len(before)+i]
				if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
					t.Fatal("caller versions or separate forward transaction contract changed")
				}
			}
			if strings.Contains(got[len(before)].UpSQL(), "DROP CONSTRAINT") || strings.Contains(got[len(before)+1].UpSQL(), "DROP CONSTRAINT") {
				t.Fatal("legacy guard removed before validated cutover")
			}
			got[0] = migrations.Migration{}
			unchanged, err := tc.base.Load(ctx)
			if err != nil || !reflect.DeepEqual(before, unchanged) {
				t.Fatal("returned history aliases predecessor storage", err)
			}
		})
	}

	original, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	static := func(history []migrations.Migration) migrations.Source {
		return userAnonymizeMigrationHistory(func(context.Context) ([]migrations.Migration, error) { return history, nil })
	}
	makeStep := func(version migrations.Version, name, sql string) migrations.Migration {
		t.Helper()
		step, err := migrations.NewMigration(version, name, migrations.TransactionModeDefault, sql, "")
		if err != nil {
			t.Fatal(err)
		}
		return step
	}
	forged := append([]migrations.Migration(nil), original...)
	forged[6] = makeStep(7, original[6].Name(), strings.Replace(original[6].UpSQL(), "'identity.mfa.enable'", "'identity.mfa.disable'", 1))
	unknown := append(append([]migrations.Migration(nil), original...), makeStep(9, "unknown_password_consumption", actionReauthenticationConsumptionSQL))
	changed := append(append([]migrations.Migration(nil), original...), makeStep(9, "identity_password_email_reauthentication_consumption", "SELECT 1;"))
	unordered := append([]migrations.Migration(nil), original...)
	unordered[6], unordered[7] = unordered[7], unordered[6]
	valid := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 50}
	withBase := func(base migrations.Source) UserAnonymizeConsumptionMigrationSource {
		copy := valid
		copy.Base = base
		return copy
	}
	for _, tc := range []struct {
		name   string
		source UserAnonymizeConsumptionMigrationSource
	}{
		{"nil base", withBase(nil)},
		{"typed nil base", withBase(userAnonymizeMigrationHistory(nil))},
		{"missing native prefix", withBase(static(original[:7]))},
		{"changed native prefix", withBase(static(forged))},
		{"unknown suffix", withBase(static(unknown))},
		{"changed known suffix", withBase(static(changed))},
		{"unordered history", withBase(static(unordered))},
		{"zero add", UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, ValidateVersion: 45, CutoverVersion: 50}},
		{"colliding base version", UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 8, ValidateVersion: 45, CutoverVersion: 50}},
		{"colliding validation", UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 40, CutoverVersion: 50}},
		{"reverse cutover", UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 45, CutoverVersion: 44}},
		{"oversized cutover", UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 45, CutoverVersion: migrations.Version(math.MaxInt64) + 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.source.Load(ctx)
			if got != nil || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("invalid history returned partial or permissive output", err)
			}
		})
	}

	sourceFailure := errors.New("predecessor unavailable")
	failed := withBase(userAnonymizeMigrationHistory(func(context.Context) ([]migrations.Migration, error) { return original, sourceFailure }))
	if got, err := failed.Load(ctx); got != nil || !errors.Is(err, sourceFailure) {
		t.Fatal("predecessor failure classification lost", err)
	}
	if got, err := valid.Load(nil); got != nil || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context accepted", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := valid.Load(cancelled); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("context cancellation classification lost", err)
	}
	maximum := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 45, CutoverVersion: migrations.Version(math.MaxInt64)}
	if _, err := maximum.Load(ctx); err != nil {
		t.Fatal("largest allocated version rejected", err)
	}
}
