package postgres

import (
	"context"
	"errors"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// The existing UNIQUE(tenant_id,kind,canonical_value) identifier key and user
// primary key make this selection terminal. There is no reusable continuation
// to retain, so this transaction snapshot does not allocate durable list rows.
// Canonicalization belongs to the public username policy, never to this query.
const listExactUsernameSQL = `SELECT u.user_id,u.status,u.version::text
FROM identity.identifiers i
JOIN identity.users u ON u.tenant_id=i.tenant_id AND u.user_id=i.user_id
WHERE i.tenant_id=$1 AND i.kind=$2 AND i.canonical_value=$3
 AND u.status=ANY($4::text[])`

func listExactUsername(ctx context.Context, tx pgx.Tx, q identity.ListUsersQuery, statuses []string) (identity.UserPage, error) {
	var id, status, version string
	err := tx.QueryRow(ctx, listExactUsernameSQL, string(q.TenantID), string(q.Filters.IdentifierKind), q.Filters.CanonicalIdentifier, statuses).Scan(&id, &status, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.UserPage{}, nil
	}
	if err != nil {
		return identity.UserPage{}, listFailure(ctx, err)
	}
	number, err := strconv.ParseUint(version, 10, 64)
	user := identity.User{ID: identity.UserID(id), TenantID: q.TenantID, Status: identity.Status(status), Version: number}
	if err != nil || strconv.FormatUint(number, 10) != version || user.Validate(q.TenantID) != nil || !slices.Contains(statuses, status) {
		return identity.UserPage{}, identity.UnavailableError{}
	}
	return identity.UserPage{Users: []identity.User{user}}, nil
}
