package reference

import (
	"testing"

	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSecurityKeyPasswordHistoryAppendsAfterPasswordSuffixes(t *testing.T) {
	base, err := (passwordpg.MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog := []migrationHistory{{namespace: "identity_password", history: base, owners: make(map[migrations.Version]ModuleID)}}
	for _, step := range base {
		catalog[0].owners[step.Version()] = "identity/password/postgres"
	}
	got, err := securityKeyPasswordHistory(t.Context(), catalog)
	if err != nil || len(got) != 2 {
		t.Fatal("security-key password purpose not appended", err)
	}
	h := got[1]
	if h.namespace != securityKeyPasswordNamespace || len(h.history) != 3 || h.history[0].Version() != securityKeyPasswordVersion || h.history[2].Version() != securityKeyPasswordVersion+2 {
		t.Fatal("security-key password history changed allocation")
	}
	for i, step := range base {
		if got[0].history[i] != step {
			t.Fatal("predecessor bytes changed")
		}
	}
	if again, err := securityKeyPasswordHistory(t.Context(), got); err == nil || again != nil {
		t.Fatal("security-key password history installed twice")
	}
	if none, err := securityKeyPasswordHistory(t.Context(), nil); err == nil || none != nil {
		t.Fatal("security-key password history composed without a password history")
	}
}

// A database that installed the enrollment purpose keeps it in the catalog
// when enrollment is deselected but the history is retained, and only then.
func TestSecurityKeyPasswordHistoryFollowsRetention(t *testing.T) {
	for _, retain := range []bool{false, true} {
		c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
		s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyEnrollmentHistory: retain}}}
		catalog, err := s.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range catalog {
			found = found || h.namespace == securityKeyPasswordNamespace
		}
		if found != retain {
			t.Fatal("security-key password history did not follow retention", retain)
		}
	}
}
