//go:build integration

package postgres

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// signupComposingBase installs the shared request preparation disposition
// through password change input and returns that history as a source.
func signupComposingBase(t *testing.T) (context.Context, *database.Pool, migrations.Source) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 19}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 20}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 21, ValidationVersion: 22}
	change := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 23}
	installUnlinkPreparationHistory(t, ctx, pool, change)
	return ctx, pool, change
}

func execSteps(t *testing.T, ctx context.Context, pool *database.Pool, steps []migrations.Migration) error {
	t.Helper()
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			return err
		}
	}
	return nil
}

func loadSteps(t *testing.T, ctx context.Context, source interface {
	Load(context.Context) ([]migrations.Migration, error)
}) []migrations.Migration {
	t.Helper()
	steps, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return steps
}

// requestInputFeatures are the request input dispositions that touch the shared
// request preparation guard, keyed by a one-letter name.
func requestInputFeatures(t *testing.T, ctx context.Context, base migrations.Source) map[string][]migrations.Migration {
	t.Helper()
	signup := loadSteps(t, ctx, UserAnonymizeSignupInputMigrationSource{Base: base, Version: 24})
	mfa := loadSteps(t, ctx, UserAnonymizeMFARequestInputMigrationSource{Version: 33, ValidationVersion: 34})
	mfa = append(mfa, loadSteps(t, ctx, UserAnonymizeMFARetiredRequestInputMigrationSource{Version: 35})...)
	return map[string][]migrations.Migration{
		"S": signup[len(signup)-1:],
		"F": loadSteps(t, ctx, UserAnonymizePasswordFirstSetInputMigrationSource{Version: 32}),
		"M": mfa,
	}
}

var quotedLiteral = regexp.MustCompile(`'[^']*'`)

// requestInputSchemaDigest reduces the request key mapping guards to what must
// not depend on install order: the set of routes the shared preparation guard
// excludes, every trigger's name, handler and kind, and every guard body.
func requestInputSchemaDigest(t *testing.T, ctx context.Context, pool *database.Pool) []string {
	t.Helper()
	var digest []string
	var definition string
	if err := pool.Raw().QueryRow(ctx, `SELECT pg_catalog.pg_get_triggerdef(t.oid) FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname='request_key_mapping_preparation_guard'`).Scan(&definition); err != nil {
		t.Fatal(err)
	}
	routes := quotedLiteral.FindAllString(definition, -1)
	slices.Sort(routes)
	digest = append(digest, "excludes "+strings.Join(slices.Compact(routes), ","))
	rows, err := pool.Raw().Query(ctx, `SELECT t.tgname||' '||t.tgfoid::regprocedure::text||' '||t.tgtype::text||' '||pg_catalog.md5(p.prosrc)
 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 WHERE t.tgrelid='identity.request_key_mappings'::regclass AND NOT t.tgisinternal ORDER BY t.tgname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		digest = append(digest, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestSignupInputComposesWithRequestInputDispositionsInAnyOrder(t *testing.T) {
	orders := []string{"SFM", "SMF", "FSM", "FMS", "MSF", "MFS"}
	var want []string
	for _, order := range orders {
		ctx, pool, base := signupComposingBase(t)
		features := requestInputFeatures(t, ctx, base)
		for _, name := range order {
			if err := execSteps(t, ctx, pool, features[string(name)]); err != nil {
				t.Fatal("install", order, string(name), err)
			}
		}
		if err := RequireRequestPreparationExclusions(ctx, pool); err != nil {
			t.Fatal("install order", order, "lost an exclusion", err)
		}
		got := requestInputSchemaDigest(t, ctx, pool)
		if want == nil {
			want = got
			if !strings.Contains(got[0], "'"+signupOutputPurpose+"'") || !strings.Contains(got[0], "'identity.mfa.otp-send'") {
				t.Fatal("the shared guard does not exclude both signup and MFA routes", got[0])
			}
			continue
		}
		if !slices.Equal(got, want) {
			t.Fatalf("install order %s reached a different request input schema:\n%v\nwant\n%v", order, got, want)
		}
	}
	t.Log(len(orders), "install orders converged on one request input schema")
}

func TestSignupInputComposingExcludesWhatTheOriginalExcluded(t *testing.T) {
	ctx, pool, base := signupComposingBase(t)
	if err := execSteps(t, ctx, pool, requestInputFeatures(t, ctx, base)["S"]); err != nil {
		t.Fatal(err)
	}
	composing := requestInputSchemaDigest(t, ctx, pool)
	ctx, pool, _ = signupComposingBase(t)
	legacy, err := UserAnonymizeSignupInputLegacyStep(ctx, 24)
	if err != nil {
		t.Fatal(err)
	}
	if err := execSteps(t, ctx, pool, []migrations.Migration{legacy}); err != nil {
		t.Fatal(err)
	}
	if original := requestInputSchemaDigest(t, ctx, pool); !slices.Equal(original, composing) {
		t.Fatalf("the composing step installs a different disposition:\n%v\noriginal\n%v", composing, original)
	}
}

// The composing step never replaces an installed signup input object: over
// the original install, its own install, or any part of either it refuses.
func TestSignupInputComposingRefusesAnyInstalledSignupInput(t *testing.T) {
	for name, damage := range map[string]string{
		"original install":           ``,
		"original minus its trigger": `DROP TRIGGER request_key_mapping_signup_guard ON identity.request_key_mappings`,
		"changed function":           `CREATE OR REPLACE FUNCTION identity.guard_signup_input_disposition() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$ BEGIN RETURN NEW; END; $$`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, pool, base := signupComposingBase(t)
			legacy, err := UserAnonymizeSignupInputLegacyStep(ctx, 24)
			if err != nil {
				t.Fatal(err)
			}
			if err := execSteps(t, ctx, pool, []migrations.Migration{legacy}); err != nil {
				t.Fatal(err)
			}
			if damage != "" {
				if _, err := pool.Raw().Exec(ctx, damage); err != nil {
					t.Fatal(err)
				}
			}
			err = execSteps(t, ctx, pool, requestInputFeatures(t, ctx, base)["S"])
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "55000" {
				t.Fatal("the composing step ran over an installed signup input object", err)
			}
		})
	}
}

// The original signup input step replaced the whole shared predicate, so a
// database that applied it after other input dispositions lost their route
// exclusions. The exclusion check names every lost route; the composing step
// keeps them all.
func TestRequestPreparationExclusionsNameRoutesTheOriginalSignupDropped(t *testing.T) {
	ctx, pool, base := signupComposingBase(t)
	features := requestInputFeatures(t, ctx, base)
	for _, name := range []string{"F", "M"} {
		if err := execSteps(t, ctx, pool, features[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := RequireRequestPreparationExclusions(ctx, pool); err != nil {
		t.Fatal("first-set and MFA input left an exclusion missing", err)
	}
	legacy, err := UserAnonymizeSignupInputLegacyStep(ctx, 24)
	if err != nil {
		t.Fatal(err)
	}
	if err := execSteps(t, ctx, pool, []migrations.Migration{legacy}); err != nil {
		t.Fatal(err)
	}
	err = RequireRequestPreparationExclusions(ctx, pool)
	var lost RequestPreparationExclusionError
	if !errors.As(err, &lost) {
		t.Fatal("the original signup input step's dropped exclusions went unnoticed", err)
	}
	_, mfaRoutes := requestPreparationExclusions()
	want := []string{passwordFirstSetPurpose}
	for _, r := range mfaRoutes {
		if strings.HasPrefix(r, "identity.mfa.") {
			want = append(want, r)
		}
	}
	slices.Sort(want)
	if !slices.Equal(lost.Missing, want) {
		t.Fatalf("the exclusion check named %v, want %v", lost.Missing, want)
	}
	if err := execSteps(t, ctx, pool, features["S"]); err == nil {
		t.Fatal("the composing step ran over the original signup input install")
	}
	// The documented remediation restores exactly the named exclusions.
	repair, err := RequestPreparationExclusionRepairSQL(lost.Missing)
	if err != nil {
		t.Fatal(err)
	}
	// Run it the way an operator would: on its own connection, as one script.
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Conn().PgConn().Exec(ctx, repair).ReadAll()
	conn.Release()
	if err != nil {
		t.Fatal("the documented repair failed", err)
	}
	if err := RequireRequestPreparationExclusions(ctx, pool); err != nil {
		t.Fatal("the documented repair left an exclusion missing", err)
	}
	for _, bad := range [][]string{nil, {"identity.unknown"}, {passwordFirstSetPurpose, passwordFirstSetPurpose}} {
		if _, err := RequestPreparationExclusionRepairSQL(bad); err == nil {
			t.Fatal("the repair accepted routes no input guard owns", bad)
		}
	}

	ctx, pool, base = signupComposingBase(t)
	features = requestInputFeatures(t, ctx, base)
	for _, name := range []string{"F", "M", "S"} {
		if err := execSteps(t, ctx, pool, features[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := RequireRequestPreparationExclusions(ctx, pool); err != nil {
		t.Fatal("the composing step after first-set and MFA input lost an exclusion", err)
	}
}
