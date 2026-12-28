package reference

import "testing"

// The command-evidence native ledger namespace fits the migration ledger's
// 46-byte bound, which an overlong name fails only at discovery.
func TestAPIKeyCommandEvidenceNamespaceFitsTheLedger(t *testing.T) {
	if len(APIKeyCommandEvidenceMigrationNamespace) > 63-len("golib_migrations_") {
		t.Fatal("the API-key command-evidence namespace exceeds the migration ledger bound")
	}
}
