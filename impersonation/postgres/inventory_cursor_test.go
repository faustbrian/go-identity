package impersonationpostgres

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestGrantInventoryCursorBoundToQueryAuthority(t *testing.T) {
	grant := impersonation.GrantID("AAAAAAAAAAAAAAAAAAAAAQ")
	key := [32]byte{1}
	scope := inventoryCursorScope{tenant: "tenant-one", actor: "admin-one", policyID: "policy-one", policyVersion: 9, limit: 10}
	encoded := encodeInventoryCursor(key, scope, grant)
	if actual, err := parseInventoryCursor(key, scope, encoded); err != nil || actual != grant {
		t.Fatalf("same inventory query cannot resume: %v", err)
	}
	if empty, err := parseInventoryCursor(key, scope, ""); err != nil || empty != "" {
		t.Fatalf("empty cursor must start the inventory: %v", err)
	}
	for _, tc := range []struct {
		name   string
		alter  func(*inventoryCursorScope)
		cursor string
	}{
		{"different tenant", func(s *inventoryCursorScope) { s.tenant = "tenant-two" }, encoded},
		{"different actor", func(s *inventoryCursorScope) { s.actor = "admin-two" }, encoded},
		{"different policy", func(s *inventoryCursorScope) { s.policyID = "policy-two" }, encoded},
		{"different policy version", func(s *inventoryCursorScope) { s.policyVersion++ }, encoded},
		{"different page query", func(s *inventoryCursorScope) { s.limit++ }, encoded},
		{"changed cursor", func(*inventoryCursorScope) {}, "B" + encoded[1:]},
		{"extra byte", func(*inventoryCursorScope) {}, encoded + "A"},
		{"padded", func(*inventoryCursorScope) {}, encoded + "="},
		{"overlong", func(*inventoryCursorScope) {}, strings.Repeat("A", 256)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := scope
			tc.alter(&other)
			if row, err := parseInventoryCursor(key, other, tc.cursor); row != "" || !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatalf("foreign inventory continuation did not fail closed: %v", err)
			}
		})
	}
	if row, err := parseInventoryCursor([32]byte{2}, scope, encoded); row != "" || !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("continuation from another key did not fail closed: %v", err)
	}
}

func FuzzGrantInventoryCursor(f *testing.F) {
	key := [32]byte{1}
	scope := inventoryCursorScope{tenant: "tenant-one", actor: "admin-one", policyID: "policy-one", policyVersion: 9, limit: 10}
	grant := impersonation.GrantID("AAAAAAAAAAAAAAAAAAAAAQ")
	valid := encodeInventoryCursor(key, scope, grant)
	for _, seed := range []string{"", valid, valid + "=", "\n" + valid, strings.Repeat("A", len(valid))} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		got, err := parseInventoryCursor(key, scope, input)
		switch input {
		case "":
			if got != "" || err != nil {
				t.Fatal("empty continuation must start a page")
			}
		case valid:
			if got != grant || err != nil {
				t.Fatal("original continuation must recover the exact boundary")
			}
		default:
			if got != "" || !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("changed continuation must return no boundary")
			}
		}
	})
}
