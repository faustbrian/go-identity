package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// ReadLastLoginMethod reads one exact tenant/user/privacy-namespace row from
// the primary. The caller must authenticate and authorize that scope first;
// these arguments are not credentials. The bool reports consent for this exact
// notice, including consent without a recorded success. Missing or withdrawn
// consent and another notice return zero, false, nil. A stored observation is
// advisory only: the caller's policy owns expiry and configured-method checks.
// This bounded read never writes, renews retention, logs or falls back. Errors
// are redacted typed identity invalid-input, cancellation, deadline or
// unavailable errors; malformed stored observations are unavailable.
func (r *Repository) ReadLastLoginMethod(ctx context.Context, tenant identity.TenantID, user identity.UserID, namespace, noticeVersion string) (session.LastLoginMethodObservation, bool, error) {
	if !scopeID(string(tenant)) || !scopeID(string(user)) || !scopeID(namespace) || !scopeID(noticeVersion) {
		return session.LastLoginMethodObservation{}, false, identity.InvalidInputError{Field: "session_last_login_method_scope"}
	}
	if ctx == nil || r == nil || r.pool == nil || r.pool.Raw() == nil || r.schema == "" || r.maximumDuration <= 0 {
		return session.LastLoginMethodObservation{}, false, identity.InvalidInputError{Field: "session_postgres_configuration"}
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return session.LastLoginMethodObservation{}, false, readError(bounded, err)
	}
	conn, err := r.pool.Acquire(bounded)
	if err != nil {
		return session.LastLoginMethodObservation{}, false, readError(bounded, err)
	}
	defer conn.Release()

	var consented string
	var method, observed, expires *string
	err = conn.QueryRow(bounded, lastLoginMethodReadSQL(r.schema), string(tenant), string(user), namespace, noticeVersion).Scan(&consented, &method, &observed, &expires)
	if bounded.Err() != nil {
		return session.LastLoginMethodObservation{}, false, readError(bounded, bounded.Err())
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return session.LastLoginMethodObservation{}, false, nil
	}
	if err != nil {
		return session.LastLoginMethodObservation{}, false, readError(bounded, err)
	}
	consentedAt, valid := lastLoginMethodReadInstant(consented)
	if !valid {
		return session.LastLoginMethodObservation{}, false, identity.UnavailableError{}
	}
	if method == nil && observed == nil && expires == nil {
		return session.LastLoginMethodObservation{}, true, nil
	}
	if method == nil || observed == nil || expires == nil || !lastLoginMethodStoredID(*method) {
		return session.LastLoginMethodObservation{}, false, identity.UnavailableError{}
	}
	authenticatedAt, validObserved := lastLoginMethodReadInstant(*observed)
	expiresAt, validExpiry := lastLoginMethodReadInstant(*expires)
	if !validObserved || !validExpiry || authenticatedAt.Before(consentedAt) || !expiresAt.After(authenticatedAt) {
		return session.LastLoginMethodObservation{}, false, identity.UnavailableError{}
	}
	return session.LastLoginMethodObservation{
		Namespace: namespace, NoticeVersion: noticeVersion, Method: session.LoginMethodID(*method),
		AuthenticatedAt: authenticatedAt, ExpiresAt: expiresAt,
	}, true, nil
}

func lastLoginMethodReadSQL(schema string) string {
	return `SELECT consented_at,method,observed_at,expires_at FROM ` + schema + `.last_login_methods
 WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3 AND notice_version=$4`
}

func lastLoginMethodReadInstant(raw string) (time.Time, bool) {
	instant, err := time.Parse(storedTimeLayout, raw)
	return instant, err == nil && sessionReadTime(instant) && instant.UTC().Format(storedTimeLayout) == raw
}

// Match the native last_login_methods_method_v1 constraint without accepting a
// malformed row as an unknown configured method. Policy selection is separate.
func lastLoginMethodStoredID(method string) bool {
	if len(method) < 1 || len(method) > 64 {
		return false
	}
	for i := range len(method) {
		b := method[i]
		if b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || i > 0 && (b == '.' || b == '_' || b == ':' || b == '-') {
			continue
		}
		return false
	}
	return true
}
