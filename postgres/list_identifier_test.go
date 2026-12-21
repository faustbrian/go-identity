package postgres

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserListExactUsernameQuery(t *testing.T) {
	query := identity.ListUsersQuery{
		TenantID: "synthetic-directory", Limit: 1, ExpiresAt: time.Now().Add(time.Minute),
		Filters: identity.UserListFilters{Statuses: []identity.Status{identity.StatusSuspended, identity.StatusActive}, IdentifierKind: identity.IdentifierUsername, CanonicalIdentifier: "synthetic.user"},
	}
	statuses, err := listQuery(query)
	if err != nil || len(statuses) != 2 || statuses[0] != "active" || statuses[1] != "suspended" {
		t.Fatal("exact canonical username query was not admitted", err)
	}
	if query.Filters.Statuses[0] != identity.StatusSuspended {
		t.Fatal("query validation changed caller-owned filters")
	}
	for _, change := range []func(*identity.ListUsersQuery){
		func(q *identity.ListUsersQuery) { q.Filters.IdentifierKind = "" },
		func(q *identity.ListUsersQuery) { q.Filters.CanonicalIdentifier = "" },
		func(q *identity.ListUsersQuery) { q.Filters.IdentifierKind = identity.IdentifierEmail },
		func(q *identity.ListUsersQuery) { q.Filters.CanonicalIdentifier = strings.Repeat("a", 513) },
		func(q *identity.ListUsersQuery) { q.Filters.CanonicalIdentifier = string([]byte{0xff}) },
		func(q *identity.ListUsersQuery) {
			snapshot, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			q.Cursor, err = identity.NewCursor(snapshot, 1)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		changed := query
		change(&changed)
		if _, err := listQuery(changed); err == nil {
			t.Fatal("unpaired, unsupported, oversized or nonterminal username query was admitted")
		}
	}
}
