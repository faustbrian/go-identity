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

func TestUserAnonymizeMFAPrimaryRecordMigrationRetainsNativeHistory(t *testing.T) {
	username := UsernameMFAMigrationSource{Base: MigrationSource{}, Version: 20}
	allOperations := PhoneMFASigninMigrationSource{Base: username, Version: 25, UsernameMFA: true}
	consumption := UserAnonymizeConsumptionMigrationSource{Base: allOperations, AddVersion: 60, ValidateVersion: 61, CutoverVersion: 62}
	material := UserAnonymizeMaterialMigrationSource{Base: consumption, AddVersion: 70, ValidateVersion: 71, CutoverVersion: 72}
	origins := UserAnonymizePasswordChangeOriginsMigrationSource{Base: material, Version: 75}
	signinOrigins := UserAnonymizeSigninRecordOriginsMigrationSource{Base: origins, Version: 76}
	signinRecords := UserAnonymizeSigninRecordMigrationSource{Base: signinOrigins, AddVersion: 77, ValidateVersion: 78, CutoverVersion: 79}
	for _, test := range []struct {
		name string
		base migrations.Source
	}{
		{"password", MigrationSource{}},
		{"username", username},
		{"phone without username", PhoneMFASigninMigrationSource{Base: MigrationSource{}, Version: 25}},
		{"all three MFA primary operations", allOperations},
		{"complete consumption and material", material},
		{"committed origin suffix", origins},
		{"committed completed-signin disposal with discovery", signinRecords},
		{"committed completed-signin discovery only", signinOrigins},
	} {
		t.Run(test.name, func(t *testing.T) {
			before, err := test.base.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			source := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: test.base, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
			history, err := source.Load(t.Context())
			if err != nil || len(history) != len(before)+3 || !slices.Equal(history[:len(before)], before) {
				t.Fatal("MFA primary selection changed committed native history", err)
			}
			for i, version := range []migrations.Version{80, 81, 82} {
				step := history[len(before)+i]
				if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
					t.Fatal("MFA primary migration lost separate permanent forward phases")
				}
			}
			again, err := source.Load(t.Context())
			if err != nil || !slices.Equal(history, again) {
				t.Fatal("source replay changed migration identity", err)
			}
			history[0] = migrations.Migration{}
			unchanged, err := test.base.Load(t.Context())
			if err != nil || !slices.Equal(before, unchanged) {
				t.Fatal("returned history aliased its committed predecessor", err)
			}
		})
	}
}

func TestUserAnonymizeMFAPrimaryRecordMigrationRejectsPartialHistory(t *testing.T) {
	native, err := (MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	material, err := (UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 70, ValidateVersion: 71, CutoverVersion: 72}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	signin, err := (UserAnonymizeSigninRecordMigrationSource{Base: MigrationSource{}, AddVersion: 77, ValidateVersion: 78, CutoverVersion: 79}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changedSignin := slices.Clone(signin)
	phase := changedSignin[len(changedSignin)-2]
	changedSignin[len(changedSignin)-2], err = migrations.NewMigration(phase.Version(), phase.Name(), phase.TransactionMode(), phase.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	changed := slices.Clone(native)
	old := changed[7]
	changed[7], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), old.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
	withBase := func(base migrations.Source) UserAnonymizeMFAPrimaryRecordMigrationSource {
		selected := valid
		selected.Base = base
		return selected
	}
	for _, source := range []UserAnonymizeMFAPrimaryRecordMigrationSource{
		withBase(nil), withBase(mfaPrimaryRecordMigrationTestSource(nil)),
		withBase(userAnonymizeMaterialHistory(native[:7])), withBase(userAnonymizeMaterialHistory(changed)),
		withBase(userAnonymizeMaterialHistory(material[:len(material)-1])),
		withBase(userAnonymizeMaterialHistory(signin[:len(signin)-1])),
		withBase(userAnonymizeMaterialHistory(changedSignin)),
		{Base: MigrationSource{}, ValidateVersion: 81, CutoverVersion: 82},
		{Base: MigrationSource{}, AddVersion: 8, ValidateVersion: 81, CutoverVersion: 82},
		{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 80, CutoverVersion: 82},
		{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 80},
		{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: migrations.Version(math.MaxInt64) + 1},
		{Base: valid, AddVersion: 90, ValidateVersion: 91, CutoverVersion: 92},
	} {
		if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("invalid or partial native history returned executable phases", err)
		}
	}
}

func TestUserAnonymizeMFAPrimaryRecordMigrationPreservesErrorsAndCancellation(t *testing.T) {
	source := UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}
	if history, err := source.Load(nil); history != nil || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil context returned executable history", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(canceled); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was lost or returned partial history", err)
	}
	failure := errors.New("committed native predecessor unavailable")
	source.Base = mfaPrimaryRecordMigrationTestSource(func(context.Context) ([]migrations.Migration, error) { return nil, failure })
	if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, failure) {
		t.Fatal("base failure lost its classification or returned partial history", err)
	}
}

func TestUserAnonymizeMFAPrimaryRecordMigrationKeepsNullableCutoverSeparate(t *testing.T) {
	history, err := (UserAnonymizeMFAPrimaryRecordMigrationSource{Base: MigrationSource{}, AddVersion: 80, ValidateVersion: 81, CutoverVersion: 82}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	add, validate, cutover := history[len(history)-3].UpSQL(), history[len(history)-2].UpSQL(), history[len(history)-1].UpSQL()
	if !strings.Contains(add, "NOT VALID") || !strings.Contains(validate, "VALIDATE CONSTRAINT mfa_primary_records_user_anonymize_payload") {
		t.Fatal("MFA primary shape is not expanded and validated separately")
	}
	for _, sql := range []string{add, validate} {
		if strings.Contains(sql, "DROP NOT NULL") || strings.Contains(sql, "DROP CONSTRAINT") {
			t.Fatal("MFA primary payload became nullable before validated cutover")
		}
	}
	for _, required := range []string{
		"convalidated", "pg_get_expr", "p.prosrc=$expected_guard$", "t.tgenabled IN ('O','A')",
		"t.tgattr=''::pg_catalog.int2vector", "t.tgparentid=0", "t.tgconstraint=0",
		"t.tgqual IS NULL", "t.tgnargs=0", "NOT t.tgdeferrable", "NOT t.tginitdeferred",
		"ALTER COLUMN record DROP NOT NULL", "DROP CONSTRAINT mfa_primary_records_record_check",
	} {
		if !strings.Contains(cutover, required) {
			t.Fatal("MFA primary cutover omitted an exact physical guard or nullable-payload prerequisite")
		}
	}
	if !strings.Contains(add, "NEW.record_digest") || !strings.Contains(add, "OLD.record_digest") {
		t.Fatal("one-way payload disposition omitted original digest custody")
	}
}

type mfaPrimaryRecordMigrationTestSource func(context.Context) ([]migrations.Migration, error)

func (s mfaPrimaryRecordMigrationTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}
