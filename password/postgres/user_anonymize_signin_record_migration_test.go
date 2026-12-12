package passwordpostgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeSigninRecordMigrationRetainsNativeHistory(t *testing.T) {
	username := UsernameSigninMigrationSource{Base: MigrationSource{}, Version: 10}
	threeOperations := PhonePasswordSigninMigrationSource{Base: username, Version: 11, UsernameSignin: true}
	phoneReset := PhonePasswordResetMigrationSource{Base: threeOperations, Version: 12}
	consumption := UserAnonymizeConsumptionMigrationSource{Base: phoneReset, AddVersion: 20, ValidateVersion: 21, CutoverVersion: 22}
	material := UserAnonymizeMaterialMigrationSource{Base: consumption, AddVersion: 30, ValidateVersion: 31, CutoverVersion: 32}
	changeOrigins := UserAnonymizePasswordChangeOriginsMigrationSource{Base: material, Version: 40}
	resetOrigins := UserAnonymizePasswordResetCompletionOriginsMigrationSource{Base: changeOrigins, Version: 41}
	phoneOrigins := UserAnonymizePhoneResetCompletionOriginsMigrationSource{Base: resetOrigins, Version: 42}
	for _, test := range []struct {
		name string
		base migrations.Source
	}{
		{"password only", MigrationSource{}},
		{"username", username},
		{"phone without username", PhonePasswordSigninMigrationSource{Base: MigrationSource{}, Version: 10}},
		{"all three signin operations", threeOperations},
		{"completed material and consumption", material},
		{"completed discovery histories", phoneOrigins},
	} {
		t.Run(test.name, func(t *testing.T) {
			before, err := test.base.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			source := UserAnonymizeSigninRecordMigrationSource{Base: test.base, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}
			history, err := source.Load(t.Context())
			if err != nil || len(history) != len(before)+3 || !slices.Equal(history[:len(before)], before) {
				t.Fatal("signin payload selection changed or replaced native predecessor history", err)
			}
			for i, version := range []migrations.Version{50, 51, 52} {
				step := history[len(before)+i]
				if step.Version() != version || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
					t.Fatal("signin payload migration lost a separate permanent forward phase")
				}
			}
			again, err := source.Load(t.Context())
			if err != nil || !slices.Equal(history, again) {
				t.Fatal("source replay changed the migration identity", err)
			}
			history[0] = migrations.Migration{}
			unchanged, err := test.base.Load(t.Context())
			if err != nil || !slices.Equal(before, unchanged) {
				t.Fatal("returned history aliased its native predecessor", err)
			}
		})
	}
}

func TestUserAnonymizeSigninRecordMigrationRejectsIncompleteHistory(t *testing.T) {
	native, err := (MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	material, err := (UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 30, ValidateVersion: 31, CutoverVersion: 32}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changed := slices.Clone(native)
	old := changed[4]
	changed[4], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), old.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	unordered := slices.Clone(native)
	unordered[4], unordered[5] = unordered[5], unordered[4]
	valid := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}
	withBase := func(base migrations.Source) UserAnonymizeSigninRecordMigrationSource {
		selected := valid
		selected.Base = base
		return selected
	}
	for _, test := range []struct {
		name   string
		source UserAnonymizeSigninRecordMigrationSource
	}{
		{"nil base", withBase(nil)},
		{"typed nil base", withBase(signinRecordMigrationTestSource(nil))},
		{"missing native prefix", withBase(userAnonymizeMaterialHistory(native[:4]))},
		{"changed native payload history", withBase(userAnonymizeMaterialHistory(changed))},
		{"unordered native history", withBase(userAnonymizeMaterialHistory(unordered))},
		{"incomplete material cutover", withBase(userAnonymizeMaterialHistory(material[:len(material)-1]))},
		{"zero add", UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, ValidateVersion: 51, CutoverVersion: 52}},
		{"colliding add", UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 8, ValidateVersion: 51, CutoverVersion: 52}},
		{"colliding validation", UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 50, ValidateVersion: 50, CutoverVersion: 52}},
		{"reverse cutover", UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 50}},
		{"oversized cutover", UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 50, ValidateVersion: 51, CutoverVersion: migrations.Version(math.MaxInt64) + 1}},
		{"duplicate selection", UserAnonymizeSigninRecordMigrationSource{Base: valid, AddVersion: 60, ValidateVersion: 61, CutoverVersion: 62}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if history, err := test.source.Load(t.Context()); history != nil || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("invalid or partial native history returned executable phases", err)
			}
		})
	}
}

func TestUserAnonymizeSigninRecordMigrationReferenceSigninOrdering(t *testing.T) {
	// Retain the current Reference allocations and order, including its selected
	// username/phone MFA profiles before anonymization consumption and material.
	var base migrations.Source = EmailReauthenticationMigrationSource{}
	base = UsernameSigninMigrationSource{Base: base, Version: 20}
	base = ActionReauthenticationMigrationSource{Base: base, Version: 21}
	base = UsernameMFAMigrationSource{Base: base, Version: 22}
	base = PhoneReauthenticationMigrationSource{Base: base, Version: 23}
	base = PhonePasswordSigninMigrationSource{Base: base, Version: 24, UsernameSignin: true}
	base = PhoneMFASigninMigrationSource{Base: base, Version: 25, UsernameMFA: true}
	base = UserAnonymizeConsumptionMigrationSource{Base: base, AddVersion: 60, ValidateVersion: 61, CutoverVersion: 62}
	base = UserAnonymizeMaterialMigrationSource{Base: base, AddVersion: 70, ValidateVersion: 71, CutoverVersion: 72}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal("load the current Reference signin predecessor ordering", err)
	}
	history, err := (UserAnonymizeSigninRecordMigrationSource{Base: base, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}).Load(t.Context())
	if err != nil || len(history) != len(before)+3 || !slices.Equal(history[:len(before)], before) {
		t.Fatal("signin payload selection cannot preserve the current optional Reference ordering", err)
	}
}

func TestUserAnonymizeSigninRecordMigrationPreservesCancellationAndErrors(t *testing.T) {
	source := UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context returned executable history", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(canceled); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was lost or returned partial history", err)
	}
	failure := errors.New("native predecessor unavailable")
	source.Base = signinRecordMigrationTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, failure
	})
	if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, failure) {
		t.Fatal("base failure lost its classification or returned partial history", err)
	}
}

func TestUserAnonymizeSigninRecordMigrationKeepsNullableCutoverSeparate(t *testing.T) {
	history, err := (UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 50, ValidateVersion: 51, CutoverVersion: 52}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	add, validate, cutover := history[len(history)-3].UpSQL(), history[len(history)-2].UpSQL(), history[len(history)-1].UpSQL()
	for _, sql := range []string{add, validate} {
		if strings.Contains(sql, "DROP NOT NULL") || strings.Contains(sql, "DROP CONSTRAINT") {
			t.Fatal("payload became nullable before its separate validated cutover")
		}
	}
	if !strings.Contains(add, "NOT VALID") || !strings.Contains(validate, "VALIDATE CONSTRAINT signin_records_user_anonymize_payload") ||
		!strings.Contains(cutover, "convalidated") || !strings.Contains(cutover, "pg_get_expr") ||
		!strings.Contains(cutover, "tgenabled") || !strings.Contains(cutover, "ALTER COLUMN record DROP NOT NULL") ||
		!strings.Contains(cutover, "t.tgattr=''::pg_catalog.int2vector") || !strings.Contains(cutover, "t.tgparentid=0") ||
		!strings.Contains(cutover, "t.tgconstraint=0") ||
		!strings.Contains(cutover, "DROP CONSTRAINT signin_records_record_check") {
		t.Fatal("selected SQL omitted its separate validated payload/physical-guard cutover")
	}
	for _, name := range []string{"proof_id", "tenant_id", "user_id", "command_id", "purpose"} {
		if strings.Contains(cutover, "DROP COLUMN "+name) {
			t.Fatal("payload cutover removed structural original custody")
		}
	}
}

type signinRecordMigrationTestSource func(context.Context) ([]migrations.Migration, error)

func (s signinRecordMigrationTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}
