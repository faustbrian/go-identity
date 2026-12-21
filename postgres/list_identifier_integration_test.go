//go:build integration

package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserListStatusOnlyNativeRegression(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	testUserListing(t, ctx, pool, repo)
}

// These are ordinary stored directory fixtures, not an account, credential,
// authentication, or permission grant. No optional schema is selected.
func TestUserListExactUsernameNative(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('canonical-list','a','active',18446744073709551615),('canonical-list','b','suspended',2),
 ('canonical-list','c','active',3),('canonical-other','a','active',4);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,version,verification_state,verification_version) VALUES
 ('canonical-list','a','username-a','username','synthetic.user','Synthetic.User',1,1,1),
 ('canonical-list','b','username-b','username','synthetic.suspended','Synthetic.Suspended',1,1,1),
 ('canonical-other','a','username-a','username','synthetic.user','Synthetic.User',1,1,1)`); err != nil {
		t.Fatal(err)
	}
	base := identity.ListUsersQuery{
		TenantID: "canonical-list", Limit: 1, ExpiresAt: time.Now().Add(time.Minute),
		Filters: identity.UserListFilters{Statuses: []identity.Status{identity.StatusActive}, IdentifierKind: identity.IdentifierUsername, CanonicalIdentifier: "synthetic.user"},
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.ListUsersQuery)
		want   []identity.User
	}{
		{"exact", func(*identity.ListUsersQuery) {}, []identity.User{{ID: "a", TenantID: "canonical-list", Status: identity.StatusActive, Version: math.MaxUint64}}},
		{"raw case is not folded", func(q *identity.ListUsersQuery) { q.Filters.CanonicalIdentifier = "Synthetic.User" }, nil},
		{"missing key", func(q *identity.ListUsersQuery) { q.Filters.CanonicalIdentifier = "synthetic.other" }, nil},
		{"filtered status", func(q *identity.ListUsersQuery) { q.Filters.Statuses = []identity.Status{identity.StatusBanned} }, nil},
		{"suspended not active", func(q *identity.ListUsersQuery) { q.Filters.CanonicalIdentifier = "synthetic.suspended" }, nil},
		{"selected suspended", func(q *identity.ListUsersQuery) {
			q.Filters.CanonicalIdentifier = "synthetic.suspended"
			q.Filters.Statuses = []identity.Status{identity.StatusSuspended}
		}, []identity.User{{ID: "b", TenantID: "canonical-list", Status: identity.StatusSuspended, Version: 2}}},
		{"same key other tenant", func(q *identity.ListUsersQuery) { q.TenantID = "canonical-other" }, []identity.User{{ID: "a", TenantID: "canonical-other", Status: identity.StatusActive, Version: 4}}},
		{"absent tenant", func(q *identity.ListUsersQuery) { q.TenantID = "canonical-absent" }, nil},
		{"multiple statuses", func(q *identity.ListUsersQuery) {
			q.Filters.Statuses = []identity.Status{identity.StatusBanned, identity.StatusActive}
		}, []identity.User{{ID: "a", TenantID: "canonical-list", Status: identity.StatusActive, Version: math.MaxUint64}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := base
			tc.change(&query)
			page, err := repo.List(ctx, query)
			if err != nil || len(page.Users) != len(tc.want) || page.Next != (identity.Cursor{}) {
				t.Fatal("exact username selection did not return the bounded terminal page", err)
			}
			for i, expected := range tc.want {
				if page.Users[i] != expected {
					t.Fatal("exact canonical selection changed user, tenant, status or full version")
				}
			}
		})
	}
	var snapshots int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_list_snapshots WHERE tenant_id IN ('canonical-list','canonical-other','canonical-absent')`).Scan(&snapshots); err != nil || snapshots != 0 {
		t.Fatal("terminal unique lookup allocated reusable snapshot state", err)
	}
	statusOnly := base
	statusOnly.Filters.IdentifierKind, statusOnly.Filters.CanonicalIdentifier = "", ""
	first, err := repo.List(ctx, statusOnly)
	if err != nil || len(first.Users) != 1 || first.Users[0].ID != "a" || first.Next == (identity.Cursor{}) {
		t.Fatal("status-only continuation regressed", err)
	}
	retargeted := base
	retargeted.Cursor = first.Next
	var invalid identity.InvalidInputError
	if page, err := repo.List(ctx, retargeted); !errors.As(err, &invalid) || len(page.Users) != 0 || page.Next != (identity.Cursor{}) {
		t.Fatal("a status-only snapshot was retargeted through username filtering", err)
	}
	statusOnly.Cursor = first.Next
	last, err := repo.List(ctx, statusOnly)
	if err != nil || len(last.Users) != 1 || last.Users[0].ID != "c" || last.Next != (identity.Cursor{}) {
		t.Fatal("unchanged status-only continuation failed", err)
	}
	for _, query := range []identity.ListUsersQuery{
		func() identity.ListUsersQuery { q := base; q.ExpiresAt = time.Now().Add(-time.Second); return q }(),
		func() identity.ListUsersQuery { q := base; q.ExpiresAt = time.Now().Add(16 * time.Minute); return q }(),
	} {
		if page, err := repo.List(ctx, query); !errors.As(err, &invalid) || len(page.Users) != 0 {
			t.Fatal("exact username lookup ignored its original expiry", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if page, err := repo.List(canceled, base); !errors.Is(err, context.Canceled) || len(page.Users) != 0 {
		t.Fatal("canceled username lookup returned data", err)
	}
}
