package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// ObserveIssuedOAuthAuthorizationPreAuth reads the exact selected original flow
// from the borrowed primary for display only. One point observation checks
// canonical/index agreement, issued state and version, and the original exclusive
// expiry at database time. It takes no row lock, mutates nothing and establishes
// no transaction, cookie possession, user/client authentication or permission.
// The result may cease to be issued immediately after observation; it is not an
// admission token. The OAuth owner must verify actual cookie custody and current
// client/request policy separately. Protected effects must still use the locked
// selected admission/reserve/finalize helpers in their original coordinator Work.
// No lifetime, freshness, reservation or historical record is renewed.
func ObserveIssuedOAuthAuthorizationPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID, scope session.OAuthAuthorizationPreAuthScope) (session.PreAuthTransaction, error) {
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !scopeID(string(tenant)) || scope.Validate() != nil {
		return session.PreAuthTransaction{}, identity.InvalidInputError{Field: "session_oauth_authorization_preauth"}
	}
	if _, err := identity.ParsePreAuthTransactionID(string(id)); err != nil {
		return session.PreAuthTransaction{}, identity.InvalidInputError{Field: "session_oauth_authorization_preauth"}
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	if bounded.Err() != nil {
		return session.PreAuthTransaction{}, readError(bounded, bounded.Err())
	}
	rows, err := q.Query(bounded, `SELECT record,issued_at,expires_at,digest_version,digest,issued_version::text,state,version::text,clock_timestamp() FROM `+pgx.Identifier{c.Schema}.Sanitize()+`.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(tenant), string(id))
	if err != nil {
		return session.PreAuthTransaction{}, readError(bounded, err)
	}
	if nilSessionHandle(rows) {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil || bounded.Err() != nil {
			return session.PreAuthTransaction{}, readError(bounded, err)
		}
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	var indexed preAuthIndexedRecord
	var state, currentVersion string
	var observedAt time.Time
	if err = rows.Scan(&indexed.payload, &indexed.issued, &indexed.expires, &indexed.keyVersion, &indexed.digest, &indexed.version, &state, &currentVersion, &observedAt); err != nil {
		return session.PreAuthTransaction{}, readError(bounded, err)
	}
	if rows.Next() {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	if err = rows.Err(); err != nil || bounded.Err() != nil {
		return session.PreAuthTransaction{}, readError(bounded, err)
	}
	record, err := indexed.restore(tenant, id, preAuthIssueProfile{oauthAuthorization: scope})
	if err != nil {
		return session.PreAuthTransaction{}, err
	}
	if state != "issued" || currentVersion != indexed.version {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	bound, err := record.OAuthAuthorizationBindings()
	if err != nil {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	if record.CheckOAuthAuthorization(observedAt, bound.Transaction.Binding, scope, bound.Transaction.Cookie) != nil {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	return record, nil
}
