package reference

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// signupInputDisposition builds the shared request preparation disposition
// history with signup and MFA input selected, as the catalog does.
func signupInputDisposition(t *testing.T) (migrationHistory, []migrations.Migration) {
	t.Helper()
	ctx := t.Context()
	base := kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 5200, ValidationVersion: 5201}
	change := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 5202}
	full, err := (kernel.UserAnonymizeSignupInputMigrationSource{Base: change, Version: 5203}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := slices.Clone(full[len(full)-4:])
	mfa, err := (kernel.UserAnonymizeMFARequestInputMigrationSource{Version: 5210, ValidationVersion: 5211}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := (kernel.UserAnonymizeMFARetiredRequestInputMigrationSource{Version: 5212}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mfa = append(mfa, retired...)
	history = append(history, mfa...)
	h := migrationHistory{namespace: requestPreparationDispositionNamespace, history: history,
		owners: map[migrations.Version]ModuleID{5200: "identity/postgres", 5201: "identity/postgres", 5202: "identity/postgres",
			5203: "identity/postgres", 5210: "identity/postgres", 5211: "identity/postgres", 5212: "identity/postgres"},
		guards: []migrationGuard{{version: 5203, schema: "identity", functions: []string{"guard_signup_input_disposition"}},
			{version: 5210, schema: "identity", functions: []string{"guard_mfa_request_input_disposition"}}}}
	if h.variants, err = signupInputVariants(ctx, history, history[:3], true); err != nil {
		t.Fatal(err)
	}
	return h, mfa
}

// The shared ledger resolves to the canonical history while it fits; a
// ledger that recorded the original signup input step keeps it; a ledger that
// installed MFA input first appends signup input at 5213, with its owner and
// guard moved there. A checksum near-miss stays canonical and is refused.
func TestSignupInputVariantsAcceptOnlyExactLedgers(t *testing.T) {
	h, mfa := signupInputDisposition(t)
	change := h.history[:3]
	if got := h.resolve(variantRecords(t, h.history...)); !slices.Equal(got.history, h.history) {
		t.Fatal("a canonical ledger left the canonical history")
	}
	if got := h.resolve(variantRecords(t, change...)); !slices.Equal(got.history, h.history) {
		t.Fatal("a ledger before signup input left the canonical history")
	}
	legacy, err := kernel.UserAnonymizeSignupInputLegacyStep(t.Context(), 5203)
	if err != nil {
		t.Fatal(err)
	}
	original := h.resolve(variantRecords(t, append(slices.Clone(change), legacy)...))
	if original.history[3] != legacy || original.history[4].Version() != 5210 || original.owners[5203] == "" {
		t.Fatal("a ledger holding the original signup input step did not keep it")
	}
	first := h.resolve(variantRecords(t, append(slices.Clone(change), mfa...)...))
	if len(first.history) != len(h.history) || first.history[3].Version() != 5210 {
		t.Fatal("an MFA-first ledger did not resolve to the MFA-first history")
	}
	late := first.history[len(first.history)-1]
	if late.Version() != 5213 || late.Name() != "identity_signup_input_disposition_composing" {
		t.Fatal("signup input after MFA input is not the composing step at 5213", late.Version(), late.Name())
	}
	if _, ok := first.owners[5203]; ok || first.owners[5213] != "identity/postgres" || first.guards[0].version != 5213 || first.guards[1].version != 5210 {
		t.Fatal("the MFA-first history did not move signup input's owner and guard to 5213", first.owners, first.guards)
	}
	if h.owners[5203] == "" || h.guards[0].version != 5203 {
		t.Fatal("resolving a variant changed the catalog's own history")
	}
	forged, err := migrations.NewMigration(5210, mfa[0].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := h.resolve(variantRecords(t, append(slices.Clone(change), forged)...)); !slices.Equal(got.history, h.history) {
		t.Fatal("a forged MFA step was accepted as an MFA-first ledger")
	}
}

// The original signup input step is ledger-only: Reference uses it only to
// build the accepted variant, never in a planned history.
func TestSignupInputLegacyStepOnlyBuildsVariants(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	callers := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			if !strings.Contains(line, "UserAnonymizeSignupInputLegacyStep(") {
				continue
			}
			callers++
			if strings.TrimSpace(line) != "legacy, err := kernel.UserAnonymizeSignupInputLegacyStep(ctx, signup)" || file != "user_anonymization_password_change_input_migrations.go" {
				t.Fatal("the original signup input step is used outside variant construction", file, line)
			}
		}
	}
	if callers != 1 {
		t.Fatal("the original signup input step has other than one Reference caller", callers)
	}
}
