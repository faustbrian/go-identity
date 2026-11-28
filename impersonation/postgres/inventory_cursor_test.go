package impersonationpostgres

import (
	"context"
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

func TestGrantInventorySearchCursorCannotBeRebound(t *testing.T) {
	key := [32]byte{1}
	grant := impersonation.GrantID("AAAAAAAAAAAAAAAAAAAAAQ")
	ordinary := inventoryCursorScope{tenant: "tenant-one", actor: "admin-one", policyID: "policy-one", policyVersion: 9, limit: 10}
	const legacy = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBUV7crHiRjUfH63mzmInxSkh2LM8DUGaev8NCEVERDRYl"
	if got := encodeInventoryCursor(key, ordinary, grant); got != legacy {
		t.Fatal("unfiltered cursor changed across the search upgrade")
	}
	if got, err := parseInventoryCursor(key, ordinary, legacy); got != grant || err != nil {
		t.Fatalf("published unfiltered cursor no longer resumes: %v", err)
	}
	filtered := ordinary
	filtered.filter.actorID = "subject-one"
	encoded := encodeInventoryCursor(key, filtered, grant)
	if got, err := parseInventoryCursor(key, filtered, encoded); got != grant || err != nil {
		t.Fatalf("same filtered search cannot resume: %v", err)
	}
	for _, filter := range []inventoryFilter{{}, {actorID: "subject-two"}, {actorID: "Subject-one"}, {targetID: "subject-one"}} {
		rebound := ordinary
		rebound.filter = filter
		if got, err := parseInventoryCursor(key, rebound, encoded); got != "" || !errors.Is(err, identity.ForbiddenError{}) {
			t.Fatalf("changed search recovered a page boundary: %v", err)
		}
	}
	if got, err := parseInventoryCursor(key, filtered, legacy); got != "" || !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("unfiltered cursor unexpectedly resumed filtered search: %v", err)
	}
}

func TestGrantInventorySearchNeedsExplicitSelection(t *testing.T) {
	withoutSearch := &GrantInventoryService{native: &Service{}}
	input := GrantInventoryInput{Tenant: "tenant-one", Limit: 10, ActorID: "admin-one"}
	page, err := withoutSearch.ListGrants(context.Background(), input)
	if !errors.Is(err, identity.UnavailableError{}) || page.Entries != nil || page.NextCursor != "" {
		t.Fatalf("unselected inventory filter read or exposed a page: %v", err)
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
