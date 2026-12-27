package reference

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	native "github.com/faustbrian/go-passkey/postgres"
)

// Password compromise is composed only beside password sign-in and the
// canonical link reset: an email-code reset never restores a compromised
// password, so without the link reset compromised users would have no way back.
func TestPasswordCompromiseRequiresTheLinkReset(t *testing.T) {
	var invalid identity.InvalidInputError
	selected := StoreConfiguration{PasswordCompromise: &PasswordCompromiseConfiguration{PolicyID: "incident-response"}, PasswordSignin: &PasswordSigninConfiguration{}, PasswordReset: &PasswordResetConfiguration{}}
	if err := validatePasswordCompromiseSelection(selected); err != nil {
		t.Fatal("a graph with sign-in and the link reset was refused", err)
	}
	for name, change := range map[string]func(*StoreConfiguration){
		"no link reset, email-code only": func(c *StoreConfiguration) {
			c.PasswordReset, c.EmailOTPReset = nil, &EmailOTPResetConfiguration{}
		},
		"no password sign-in": func(c *StoreConfiguration) { c.PasswordSignin = nil },
		"no policy":           func(c *StoreConfiguration) { c.PasswordCompromise = &PasswordCompromiseConfiguration{} },
	} {
		c := selected
		change(&c)
		if err := validatePasswordCompromiseSelection(c); !errors.As(err, &invalid) {
			t.Fatal("an incomplete password compromise graph was composed", name, err)
		}
	}
	if err := validatePasswordCompromiseSelection(StoreConfiguration{}); err != nil {
		t.Fatal("an unselected password compromise was refused", err)
	}
}

// Password compromise and passkey sign-in, whose clone verdict marks the
// passkey compromised, share the one identity_credential_compromise ledger:
// either selection installs it once, and neither installs it twice.
func TestCredentialCompromiseLedgerIsSharedBySelections(t *testing.T) {
	ctx := context.Background()
	base, err := (kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 1014}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	catalog := []migrationHistory{{namespace: "identity", history: base}}
	signin := &passkeyState{signin: &native.SigninService{}}
	for name, c := range map[string]struct {
		features *featureState
		want     int
	}{
		"none":                   {&featureState{}, 0},
		"passkey without signin": {&featureState{passkey: &passkeyState{}}, 0},
		"password":               {&featureState{passwordCompromise: &passwordCompromiseState{}}, 1},
		"passkey signin":         {&featureState{passkey: signin}, 1},
		"both":                   {&featureState{passwordCompromise: &passwordCompromiseState{}, passkey: signin}, 1},
	} {
		got, err := (StoreSet{state: &storeState{features: c.features}}).credentialCompromiseMigrationCatalog(ctx, catalog)
		if err != nil {
			t.Fatal(name, err)
		}
		ledgers := 0
		for _, h := range got {
			if h.namespace == "identity_credential_compromise" {
				ledgers++
				if len(h.history) != 1 || h.history[0].Version() != 10000 || h.owners[10000] != "identity/postgres" {
					t.Fatal("ledger shape changed", name)
				}
			}
		}
		// A password compromise also selects its cascade storage; passkey
		// sign-in adds only the shared evidence ledger.
		password := c.features.passwordCompromise != nil
		if ledgers != c.want || !password && len(got) != len(catalog)+c.want || password && catalogEntry(got, passwordCompromiseCascadeHistory) == nil {
			t.Fatal("credential compromise ledger selection", name, ledgers)
		}
	}
}

func passwordCompromiseKernelCatalog(t *testing.T) []migrationHistory {
	t.Helper()
	history, err := (kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 1014}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return []migrationHistory{{namespace: "identity", history: history}}
}

func catalogEntry(catalog []migrationHistory, namespace string) []migrations.Migration {
	for _, h := range catalog {
		if h.namespace == namespace {
			return h.history
		}
	}
	return nil
}

// The native cascade storage prefix is byte-identical whether the
// administrative MFA reset selected it first or the password compromise
// cascade selects it alone, and the compromise cascade's 5500/5501 ledger
// always comes last.
func TestPasswordCompromiseCascadeCatalogKeepsTheSharedPrefix(t *testing.T) {
	alone, err := passwordCompromiseCascadeCatalog(t.Context(), passwordCompromiseKernelCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	adminFirst, err := nativeCascadeStorageCatalog(t.Context(), passwordCompromiseKernelCatalog(t))
	if err != nil {
		t.Fatal(err)
	}
	adminFirst, err = passwordCompromiseCascadeCatalog(t.Context(), adminFirst)
	if err != nil {
		t.Fatal(err)
	}
	for _, namespace := range []string{"identity_identifier_removal", "identity_phone_removal_kernel", "identity_phone_change_kernel", adminMFAResetKernelHistory, passwordCompromiseCascadeHistory} {
		a, b := catalogEntry(alone, namespace), catalogEntry(adminFirst, namespace)
		if len(a) == 0 || len(a) != len(b) {
			t.Fatal("a cascade storage ledger is missing or differs in length", namespace, len(a), len(b))
		}
		for i := range a {
			if a[i].Version() != b[i].Version() || a[i].Checksum() != b[i].Checksum() || a[i].UpSQL() != b[i].UpSQL() {
				t.Fatal("a cascade storage ledger differs by selection order", namespace)
			}
		}
	}
	versions := func(namespace string) []migrations.Version {
		var out []migrations.Version
		for _, step := range catalogEntry(alone, namespace) {
			out = append(out, step.Version())
		}
		return out
	}
	if !reflect.DeepEqual(versions("identity_phone_removal_kernel"), []migrations.Version{1900}) || !reflect.DeepEqual(versions("identity_phone_change_kernel"), []migrations.Version{1901}) ||
		!reflect.DeepEqual(versions(adminMFAResetKernelHistory), []migrations.Version{5400, 5401}) || !reflect.DeepEqual(versions(passwordCompromiseCascadeHistory), []migrations.Version{5500, 5501}) ||
		!reflect.DeepEqual(versions(statusConsumerAcknowledgementHistory), []migrations.Version{5502}) {
		t.Fatal("cascade storage versions changed")
	}
	// The acknowledgement ledger follows the cascade it acknowledges, and
	// readiness requires its table and its immutability trigger function.
	if n := len(alone); n < 2 || alone[n-2].namespace != passwordCompromiseCascadeHistory || alone[n-1].namespace != statusConsumerAcknowledgementHistory ||
		len(alone[n-1].guards) != 1 || !slices.Equal(alone[n-1].guards[0].tables, []string{"status_consumer_acknowledgements"}) ||
		!slices.Equal(alone[n-1].guards[0].functions, []string{"keep_status_consumer_acknowledgement"}) {
		t.Fatal("the acknowledgement ledger does not follow the compromise cascade with its guard")
	}
	for _, h := range alone {
		for _, step := range h.history {
			if h.namespace != passwordCompromiseCascadeHistory && h.namespace != statusConsumerAcknowledgementHistory && step.Version() >= 5500 && h.namespace != "identity" {
				t.Fatal("a scope rebuild was allocated after the compromise cascade", h.namespace, step.Version())
			}
		}
	}
	again, err := passwordCompromiseCascadeCatalog(t.Context(), slices.Clone(alone))
	if err != nil || !reflect.DeepEqual(again, alone) {
		t.Fatal("reselecting the compromise cascade duplicated storage", err)
	}
}

// Readiness requires the compromise evidence, the cascade and the
// acknowledgement ledgers.
func TestPasswordCompromiseReadinessRequiresBothLedgers(t *testing.T) {
	var unavailable identity.UnavailableError
	evidence := migrationHistory{namespace: "identity_credential_compromise"}
	cascade := migrationHistory{namespace: passwordCompromiseCascadeHistory}
	acknowledgements := migrationHistory{namespace: statusConsumerAcknowledgementHistory}
	if _, err := selectCredentialCompromiseLedgers([]migrationHistory{evidence, acknowledgements}, true); !errors.As(err, &unavailable) {
		t.Fatal("a missing 5500/5501 cascade ledger was ready", err)
	}
	if _, err := selectCredentialCompromiseLedgers([]migrationHistory{cascade, acknowledgements}, true); !errors.As(err, &unavailable) {
		t.Fatal("a missing evidence ledger was ready", err)
	}
	if _, err := selectCredentialCompromiseLedgers([]migrationHistory{evidence, cascade}, true); !errors.As(err, &unavailable) {
		t.Fatal("a missing 5502 acknowledgement ledger was ready", err)
	}
	if selected, err := selectCredentialCompromiseLedgers([]migrationHistory{evidence, cascade, acknowledgements}, true); err != nil || len(selected) != 3 {
		t.Fatal("every ledger was not selected", err)
	}
	if selected, err := selectCredentialCompromiseLedgers([]migrationHistory{evidence}, false); err != nil || len(selected) != 1 {
		t.Fatal("a passkey-only selection required the password cascade ledger", err)
	}
}
