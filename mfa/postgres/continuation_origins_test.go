package mfapostgres

import (
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// everyDeclaredContinuationOrigin is every origin purpose the declared list
// names, for rows that prove an installed CHECK refuses the others.
func everyDeclaredContinuationOrigin() []string {
	var origins []string
	for _, purpose := range continuationOriginSteps {
		if purpose != "" && !slices.Contains(origins, purpose) {
			origins = append(origins, purpose)
		}
	}
	slices.Sort(origins)
	return origins
}

// Declared origins come from step names, never SQL: an undeclared step that
// touches the origin CHECK fails closed, and unrelated steps are ignored.
func TestContinuationOriginPurposesFromDeclaredSteps(t *testing.T) {
	step := func(version migrations.Version, name, sql string) migrations.Migration {
		t.Helper()
		m, err := migrations.NewMigration(version, name, migrations.TransactionModeDefault, sql, "")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	history, err := (PhoneOTPContinuationMigrationSource{Base: PasskeyContinuationMigrationSource{Base: PasswordContinuationMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4, PasswordSignin: true}, Version: 5, ValidationVersion: 6}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, step(7, "unrelated", "SELECT 1;"))
	got, ok := ContinuationOriginPurposes(history)
	if want := []string{"identity.magic-link.consume", "identity.passkey.signin-verify", "identity.password.signin", "identity.phone.signin"}; !ok || !slices.Equal(got, want) {
		t.Fatal("declared origins of the selected steps", got)
	}
	// A format()-built origin step is declared by name like a literal one.
	oauth, err := (OAuthContinuationMigrationSource{Base: migrationList(history[:len(history)-1]), Version: 8, ValidationVersion: 9}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ContinuationOriginPurposes(oauth); !ok || !slices.Contains(got, "identity.oauth.callback") {
		t.Fatal("format()-built OAuth origin not declared", got)
	}
	if got, ok := ContinuationOriginPurposes(append(slices.Clone(history), step(10, "operator_origin", "ALTER TABLE identity_mfa.continuations ADD CONSTRAINT continuations_origin_purpose_x CHECK(true);"))); ok || got != nil {
		t.Fatal("an undeclared origin step was guessed", got)
	}
	if len(everyDeclaredContinuationOrigin()) != 8 {
		t.Fatal("declared native continuation origins changed", everyDeclaredContinuationOrigin())
	}
}
