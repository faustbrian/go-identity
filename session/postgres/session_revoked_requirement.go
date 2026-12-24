package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequireSessionRevoked proves, inside the caller's Work, that the exact
// session of user is durably revoked, whichever revocation revoked it
// (single, set, family, administrative or provider deletion). It locks the
// session row FOR SHARE until the Work ends. Install
// SessionRevocationFinalMigrationSource so a revoked session can never become
// active again. A missing row, for example one purged after expiry, or an
// active one is ErrForbidden; the caller owns authority and must prove expiry
// separately. It reads no session payload and grants nothing.
func (r *Repository) RequireSessionRevoked(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	tenant identity.TenantID, user identity.UserID, sessionID string,
) error {
	if ctx == nil || r == nil || owner == nil || r.maximumDuration <= 0 || !scopeID(string(tenant)) || !scopeID(string(user)) || !scopeID(sessionID) {
		return session.ErrInvalidSessionCommand
	}
	b, _, _, err := w.FeatureScope(owner)
	if err != nil || b.TenantID != tenant {
		return session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	rows, err := w.Query(bounded, `SELECT state FROM `+r.schema+`.sessions WHERE tenant_id=$1 AND session_id=$2 AND user_id=$3 FOR SHARE`,
		string(tenant), sessionID, string(user))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var state string
	if err := rows.Scan(&state); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if state != "revoked" {
		return identity.ForbiddenError{}
	}
	return nil
}
