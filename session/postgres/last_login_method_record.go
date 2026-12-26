package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func (e *PasswordSigninEffect) recordLastLoginMethod(ctx context.Context, w kernel.Work, spec session.SessionSpec) error {
	return recordLastLoginMethod(ctx, w, e.native.schema, *e.lastLogin, spec, e.lastLoginMethod, spec.Authentication.Proof.IssuedAt)
}

func recordLastLoginMethod(ctx context.Context, w kernel.Work, schema string, policy session.LastLoginMethodPolicy, spec session.SessionSpec, method session.LoginMethodID, authenticatedAt time.Time) error {
	obs, err := policy.Observe(method, authenticatedAt)
	if err != nil {
		return err
	}
	affected, err := w.Exec(ctx, lastLoginMethodRecordSQL(schema), string(spec.TenantID), string(spec.UserID), obs.Namespace, obs.NoticeVersion,
		string(obs.Method), obs.AuthenticatedAt.Format(storedTimeLayout), obs.ExpiresAt.Format(storedTimeLayout))
	if err != nil {
		return readError(ctx, err)
	}
	if affected > 1 {
		return identity.UnavailableError{}
	}
	return nil
}

func lastLoginMethodRecordSQL(schema string) string {
	// An UPDATE is both the consent check and serialization point against
	// withdrawal. A signin cannot recreate a deleted preference row. Consent
	// granted after the original proof and delayed older successes also lose.
	return `UPDATE ` + schema + `.last_login_methods SET method=$5,observed_at=$6,expires_at=$7
 WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3 AND notice_version=$4
 AND consented_at<$6 AND (observed_at IS NULL OR observed_at<$6)`
}
