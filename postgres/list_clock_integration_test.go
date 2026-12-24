//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// TestUserListFirstPageAcrossClocks stamps a first page's expiry on an
// application clock ahead of or behind PostgreSQL with the maximum 15 minute
// cursor lifetime. Within identity.MaximumStampLead the page is listed;
// beyond it the query is refused.
func TestUserListFirstPageAcrossClocks(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	for _, tc := range []struct {
		name   string
		ahead  time.Duration
		listed bool
	}{
		{"application 2s ahead", 2 * time.Second, true},
		{"application 100ms behind", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var now time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			page, err := repo.List(ctx, identity.ListUsersQuery{TenantID: "tenant-a", Filters: identity.UserListFilters{Statuses: []identity.Status{identity.StatusActive}}, Limit: 10, ExpiresAt: now.Add(tc.ahead).Add(15 * time.Minute)})
			if tc.listed && (err != nil || len(page.Users) != 2) {
				t.Fatal("first page within the maximum stamp lead was refused", tc.ahead, err)
			}
			if !tc.listed && !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("first page beyond the maximum stamp lead was listed", tc.ahead, err)
			}
		})
	}
}
