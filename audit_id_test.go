package identity_test

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAuditIDPreservesCanonicalOpaqueRecordIdentity(t *testing.T) {
	for _, value := range []string{"01KBP00000BCvw4snX2BA8P1Y7", "record.A:12/_-", strings.Repeat("a", 128)} {
		id, err := identity.ParseAuditID(value)
		if err != nil || string(id) != value || !id.Valid() {
			t.Fatal("an accepted record identity was changed or rejected", err)
		}
	}
	for _, value := range []string{"", strings.Repeat("a", 129), "trailing ", " leading", "two words", "x\x00", "x\n", "x\x7f", "é"} {
		id, err := identity.ParseAuditID(value)
		if id != "" || !errors.Is(err, identity.ErrInvalidAuditID) || identity.AuditID(value).Valid() {
			t.Fatal("an invalid record identity entered the audit contract")
		}
	}
}
