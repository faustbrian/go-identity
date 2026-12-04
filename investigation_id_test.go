package identity_test

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestInvestigationIDPreservesOpaqueIdentityWithoutAuthority(t *testing.T) {
	for _, raw := range []string{"Case.ID-01/_", "case.ID-01/_", strings.Repeat("x", 128)} {
		id, err := identity.ParseInvestigationID(raw)
		if err != nil || !id.Valid() || string(id) != raw {
			t.Fatal("valid investigation identity was rejected or normalized", err)
		}
	}
	for _, raw := range []string{"", strings.Repeat("x", 129), "x y", "x\x00", "x\x7f", "é"} {
		id, err := identity.ParseInvestigationID(raw)
		if id != "" || !errors.Is(err, identity.ErrInvalidInvestigationID) || identity.InvestigationID(raw).Valid() {
			t.Fatal("invalid investigation identity was accepted")
		}
	}
}
