package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func (e *PasswordSigninEffect) recordLastLoginMethod(ctx context.Context, w kernel.Work, spec session.SessionSpec) error {
	obs, err := e.lastLogin.Observe("password", spec.Authentication.Proof.IssuedAt)
	if err != nil {
		return err
	}
	affected, err := w.Exec(ctx, lastLoginMethodRecordSQL(e.native.schema), string(spec.TenantID), string(spec.UserID), obs.Namespace, obs.NoticeVersion,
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
