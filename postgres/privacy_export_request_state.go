package postgres

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// PrivacyExportRequestState is a primary observation for preparing exact export
// intent, not authorization or a stable snapshot. Admission must recheck these
// versions under the existing PrivacyExportUnitOfWork's locks.
type PrivacyExportRequestState struct {
	IdentityVersion, AuthorityVersion, PrivacyEpoch uint64
}

func (PrivacyExportRequestState) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportRequestState(redacted)"))
}

const privacyExportRequestStateSQL = `SELECT tenant_id,user_id,status,version::text,authority_version::text,privacy_epoch::text,privacy_disposition
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`

type privacyExportRequestStateRow struct {
	tenant, user, status, identity, authority, epoch, disposition string
}

// PrivacyExportRequestState reads one exact subject on the configured primary.
// Invoke only after native authentication and policy admission. It performs no
// write, cut capture, epoch allocation or proof issuance; a concurrent change
// is denied by the existing durable owner's exact-version checks.
func (r *Repository) PrivacyExportRequestState(ctx context.Context, tenant identity.TenantID, user identity.UserID) (PrivacyExportRequestState, error) {
	if r == nil || r.pool == nil || r.pool.Raw() == nil || ctx == nil || r.maximumDuration <= 0 || r.maximumDuration > time.Minute {
		return PrivacyExportRequestState{}, identity.InvalidInputError{Field: "privacy_export_request_configuration"}
	}
	if err := (identity.User{TenantID: tenant, ID: user, Status: identity.StatusActive, Version: 1}).Validate(tenant); err != nil {
		return PrivacyExportRequestState{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return PrivacyExportRequestState{}, readFailure(bounded, err)
	}
	var row privacyExportRequestStateRow
	err := r.pool.Raw().QueryRow(bounded, privacyExportRequestStateSQL, string(tenant), string(user)).Scan(
		&row.tenant, &row.user, &row.status, &row.identity, &row.authority, &row.epoch, &row.disposition)
	if err != nil {
		// An absent subject is a definite refusal, not an outage.
		return PrivacyExportRequestState{}, absentDenied(readFailure(bounded, err))
	}
	if err := bounded.Err(); err != nil {
		return PrivacyExportRequestState{}, readFailure(bounded, err)
	}
	return decodePrivacyExportRequestState(row, tenant, user)
}

func decodePrivacyExportRequestState(row privacyExportRequestStateRow, tenant identity.TenantID, user identity.UserID) (PrivacyExportRequestState, error) {
	zero := PrivacyExportRequestState{}
	if row.tenant != string(tenant) || row.user != string(user) {
		return zero, identity.UnavailableError{}
	}
	parse := func(raw string) (uint64, bool) {
		value, err := strconv.ParseUint(raw, 10, 64)
		return value, err == nil && value != 0 && strconv.FormatUint(value, 10) == raw
	}
	version, versionOK := parse(row.identity)
	authority, authorityOK := parse(row.authority)
	epoch, epochOK := parse(row.epoch)
	if !versionOK || !authorityOK || !epochOK {
		return zero, identity.UnavailableError{}
	}
	if row.status != "active" || row.disposition != "idle" || epoch == math.MaxUint64 {
		return zero, identity.ForbiddenError{}
	}
	return PrivacyExportRequestState{IdentityVersion: version, AuthorityVersion: authority, PrivacyEpoch: epoch}, nil
}
