package reference

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// Anonymization with admin password set selects the shared guard split,
// request-key expiry (once) and, last, the expiry input guard.
func TestExpiredRequestInputCatalogFollowsItsPrerequisites(t *testing.T) {
	ctx := t.Context()
	for name, row := range map[string]struct {
		config StoreConfiguration
		want   bool
	}{
		"anonymization alone":      {StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}}, false},
		"admin password set alone": {StoreConfiguration{AdminPasswordSet: &AdminPasswordSetConfiguration{}}, false},
		"both":                     {StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}, AdminPasswordSet: &AdminPasswordSetConfiguration{}}, true},
	} {
		if got := row.config.eraseExpiredRequestInputs(); got != row.want {
			t.Error(name, got)
		}
	}
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selected := &userAnonymizationState{eraseExpiredRequestInputs: true}
	migrations := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", signinSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment"}
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{composed: true, migrations: migrations, userAnonymization: selected}}}
	catalog, err := stores.userAnonymizationPasswordChangeInputMigrationCatalog(ctx, []migrationHistory{{namespace: "identity", history: base}})
	if err != nil {
		t.Fatal(err)
	}
	catalog, err = stores.expiredRequestInputMigrationCatalog(ctx, catalog)
	if err != nil {
		t.Fatal(err)
	}
	position := func(step string) int {
		for i, h := range catalog {
			for _, m := range h.history {
				if m.Name() == step {
					return i
				}
			}
		}
		return -1
	}
	split := position("identity_password_change_input_disposition")
	expiry := position("identity_request_key_expiry")
	input := position("identity_request_key_expiry_input_disposition")
	if split < 0 || expiry <= split || input <= expiry || catalog[len(catalog)-1].namespace != expiredRequestInputMigrationNamespace {
		t.Fatal("the expiry input guard did not follow the guard split and request-key expiry", split, expiry, input)
	}
	again, err := stores.expiredRequestInputMigrationCatalog(ctx, catalog[:len(catalog)-1])
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, h := range again {
		for _, m := range h.history {
			if m.Name() == "identity_request_key_expiry" {
				count++
			}
		}
	}
	if count != 1 {
		t.Fatal("request-key expiry was installed twice", count)
	}
}
