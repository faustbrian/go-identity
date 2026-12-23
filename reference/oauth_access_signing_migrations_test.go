package reference

import (
	"testing"
)

// The JWT access signing step lives in its own namespace at a fixed version,
// so its predecessor and checksum never depend on which other protocol steps
// (such as workload exchange) are co-selected, and its guard is on the
// introducing step.
func TestOAuthAccessSigningHistoryIsSelectionIndependent(t *testing.T) {
	first, err := oauthAccessSigningHistory(t.Context(), "oauth_store")
	if err != nil {
		t.Fatal(err)
	}
	second, err := oauthAccessSigningHistory(t.Context(), "oauth_store")
	if err != nil {
		t.Fatal(err)
	}
	if first.namespace != oauthAccessSigningNamespace || len(first.history) != 1 || first.history[0].Version() != oauthAccessSigningVersion ||
		first.history[0].Checksum() != second.history[0].Checksum() || first.owners[oauthAccessSigningVersion] != "oauth-server/postgres" {
		t.Fatal("signing history is not a single fixed step", first.namespace, len(first.history))
	}
	if len(first.guards) != 1 || first.guards[0].version != oauthAccessSigningVersion || len(first.guards[0].tables) != 2 {
		t.Fatal("signing guard is not on the introducing step", first.guards)
	}
	other, err := oauthAccessSigningHistory(t.Context(), "other_store")
	if err != nil || other.history[0].Checksum() == first.history[0].Checksum() {
		t.Fatal("signing step does not bind its schema", err)
	}
}
