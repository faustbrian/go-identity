package reference

import (
	"bytes"
	"testing"

	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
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

// The access subject key must be dedicated: reusing the intent key or any
// token digest key yields a source the store refuses at construction.
func TestKeyedAccessSubjectRequiresADedicatedKey(t *testing.T) {
	token, err := oauth.NewTokenDigestKey(3, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	intent := [32]byte{0x41}
	dedicated := [32]byte{0x51}
	var reused [32]byte
	copy(reused[:], bytes.Repeat([]byte{0x31}, 32))
	if got := keyedAccessSubject(dedicated, intent, []oauth.TokenDigestKey{token}); got != oauthpg.AccessSubjectKeyed {
		t.Fatal("dedicated key not keyed", got)
	}
	if got := keyedAccessSubject([32]byte{}, intent, nil); got != 0 {
		t.Fatal("missing key selected a source", got)
	}
	for name, key := range map[string][32]byte{"intent": intent, "token digest": reused} {
		if got := keyedAccessSubject(key, intent, []oauth.TokenDigestKey{token}); got == oauthpg.AccessSubjectKeyed || got == 0 {
			t.Fatal("reused key accepted", name, got)
		}
	}
}
