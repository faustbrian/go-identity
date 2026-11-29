package postgres

import (
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const maximumProviderDeletionIssuanceBatch = 64

// SSOProviderDeletionIssuanceReceipt is positive original enterprise issuance
// evidence from the session owner. UserID is the original issuer receipt's
// subject, not current user or provider authority. It contains no session record,
// credential or authentication proof.
type SSOProviderDeletionIssuanceReceipt struct {
	CommandID identity.CommandID
	Purpose   string
	UserID    identity.UserID
}

// ObserveSSOProviderDeletionIssuances reads positive issuer receipts for at most
// 64 distinct canonical command IDs in the exact tenant, in input order. It
// accepts only the supported enterprise issuance profiles. Missing receipts are
// omitted: absence proves neither that issuance never happened nor that the
// originating command terminally did not commit. Empty input performs no SQL;
// invalid, duplicate and oversized input is rejected before IO. This structural
// primary observation does not authenticate a user or authorize a deletion.
func (r *Repository) ObserveSSOProviderDeletionIssuances(ctx context.Context, tenant identity.TenantID, ids []identity.CommandID) ([]SSOProviderDeletionIssuanceReceipt, error) {
	if r == nil || r.pool == nil || ctx == nil || !scopeID(string(tenant)) || len(ids) > maximumProviderDeletionIssuanceBatch {
		return nil, session.ErrInvalidSessionCommand
	}
	if len(ids) == 0 {
		return nil, nil
	}

	rawIDs := make([][]byte, len(ids))
	seen := make(map[identity.CommandID]struct{}, len(ids))
	for i, id := range ids {
		if _, duplicate := seen[id]; duplicate {
			return nil, session.ErrInvalidSessionCommand
		}
		raw, err := providerDeletionIssuanceBytes(id)
		if err != nil {
			return nil, err
		}
		seen[id] = struct{}{}
		rawIDs[i] = raw
	}

	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	rows, err := r.pool.Raw().Query(ctx, providerDeletionIssuanceBatchSelect(r.schema), string(tenant), rawIDs)
	if err != nil {
		return nil, readError(ctx, err)
	}
	defer rows.Close()
	receipts := make([]SSOProviderDeletionIssuanceReceipt, 0, len(ids))
	for rows.Next() {
		var raw []byte
		var purpose, user string
		if err := rows.Scan(&raw, &purpose, &user); err != nil {
			return nil, readError(ctx, err)
		}
		if protocol, _ := providerDeletionIssuanceProfile(purpose); protocol == "" {
			continue
		}
		receipts = append(receipts, SSOProviderDeletionIssuanceReceipt{
			CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(raw)),
			Purpose:   purpose,
			UserID:    identity.UserID(user),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, readError(ctx, err)
	}
	return receipts, nil
}

func providerDeletionIssuanceBatchSelect(schema string) string {
	// LIMIT keeps each lateral lookup a unique-key point probe instead of a
	// tenant-wide join; WITH ORDINALITY preserves the caller's selected order.
	return "SELECT requested.command_id,issuance.purpose,issuance.user_id" +
		" FROM unnest($2::bytea[]) WITH ORDINALITY AS requested(command_id,ordinal)" +
		" CROSS JOIN LATERAL (SELECT purpose,user_id FROM " + schema + ".session_issuances" +
		" WHERE tenant_id=$1 AND command_id=requested.command_id LIMIT 1) AS issuance" +
		" ORDER BY requested.ordinal"
}
