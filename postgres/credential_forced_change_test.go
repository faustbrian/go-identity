package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestCredentialPrimaryPreservesForcedPasswordGeneration(t *testing.T) {
	q := identity.CredentialAuthorityQuery{TenantID: "tenant", UserID: "user", CredentialID: "credential"}
	row := credentialStoredFixture()
	row.forcedChangeGeneration = "13"
	row.forcedChangeCredentialID = "credential"
	got, err := decodeCredentialAuthority(q, row)
	if err != nil || got.ForcedChangeGeneration != 13 || got.ForcedChangeCredentialID != "credential" || !got.Enabled || got.Credential.Version != 13 {
		t.Fatal("primary projection lost pending generation or changed enabled state", err)
	}
	for _, value := range []string{"", "01", "-1", "1.0", "14", "18446744073709551616"} {
		row.forcedChangeGeneration = value
		if got, err := decodeCredentialAuthority(q, row); err == nil || got != (identity.CredentialAuthorityRecord{}) {
			t.Fatal("corrupt/future forced generation produced partial eligibility")
		}
	}
	for _, selected := range []struct {
		kind  int16
		owner string
	}{{2, "passkey"}, {3, "identity/oauth"}} {
		other := credentialStoredFixture()
		other.kind, other.owner, other.version = selected.kind, selected.owner, "1"
		other.forcedChangeGeneration, other.forcedChangeCredentialID = "13", "password"
		got, err := decodeCredentialAuthority(q, other)
		if err != nil || got.ForcedChangeGeneration != 13 || got.ForcedChangeCredentialID != "password" || got.Credential.Version != 1 {
			t.Fatal("another credential lost user-wide forced password anchor", err)
		}
	}
}
