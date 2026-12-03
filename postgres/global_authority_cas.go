package postgres

import (
	"context"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
)

const advanceGlobalAuthoritySQL = `UPDATE identity.global_authorities SET version=version+1
WHERE authority_id=$1 AND version=$2::text::numeric`

// The only write matches the exact existing deployment and predecessor. The
// owner supplies Work.Exec; this primitive never opens or commits a transaction.
// The text-to-numeric binding preserves unsigned epochs beyond pgx int64.
func advanceDeploymentAuthorityVersion(ctx context.Context, exec func(context.Context, string, ...any) (int64, error), authorityID string, expected uint64) error {
	if ctx == nil || exec == nil || !queryScopeText(authorityID) || expected == 0 || expected == math.MaxUint64 {
		return identity.InvalidInputError{Field: "global_authority_advance"}
	}
	count, err := exec(ctx, advanceGlobalAuthoritySQL, authorityID, strconv.FormatUint(expected, 10))
	if err != nil {
		return readFailure(ctx, err)
	}
	switch count {
	case 0:
		return identity.ConflictError{}
	case 1:
		return nil
	default:
		return identity.UnavailableError{}
	}
}
