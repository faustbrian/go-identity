package reference

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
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
	base, err := (kernel.MigrationSource{}).Load(ctx)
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
		if ledgers != c.want || len(got) != len(catalog)+c.want {
			t.Fatal("credential compromise ledger selection", name, ledgers)
		}
	}
}
