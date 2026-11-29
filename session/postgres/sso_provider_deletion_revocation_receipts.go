package postgres

import (
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const maximumProviderDeletionRevocationBatch = 64

// SSOProviderDeletionRevocationReceipt is the retained target of a committed
// provider-deletion revocation. It carries only the exact command and opaque
// session ID, not a credential, session payload, or authority to revoke.
type SSOProviderDeletionRevocationReceipt struct {
	RevocationCommandID identity.CommandID
	SessionID           string
}

// ObserveSSOProviderDeletionRevocations returns positive native receipts by
// exact tenant and at most 64 distinct revocation commands, in input order.
// No live session payload is read. Missing or unrelated receipts are omitted;
// a caller must not infer non-issuance, cache invalidation, or cascade closure.
// The provider owner must separately establish authorization and cascade links.
// Empty input performs no SQL; invalid input returns no partial receipts.
func (r *Repository) ObserveSSOProviderDeletionRevocations(ctx context.Context, tenant identity.TenantID,
	ids []identity.CommandID,
) ([]SSOProviderDeletionRevocationReceipt, error) {
	if r == nil || r.pool == nil || ctx == nil || !scopeID(string(tenant)) || len(ids) > maximumProviderDeletionRevocationBatch {
		return nil, session.ErrInvalidSessionCommand
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rawIDs := make([][]byte, len(ids))
	positions := make(map[identity.CommandID]int, len(ids))
	for i, id := range ids {
		if _, duplicate := positions[id]; duplicate {
			return nil, session.ErrInvalidSessionCommand
		}
		raw, err := providerDeletionIssuanceBytes(id)
		if err != nil {
			return nil, err
		}
		positions[id], rawIDs[i] = i, raw
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	rows, err := r.pool.Raw().Query(ctx, providerDeletionRevocationBatchSelect(r.schema), string(tenant), rawIDs,
		SSOProviderDeletionSessionOperation().OperationID)
	if err != nil {
		return nil, readError(ctx, err)
	}
	defer rows.Close()
	var receipts []SSOProviderDeletionRevocationReceipt
	last := -1
	for rows.Next() {
		var raw []byte
		var id string
		if err := rows.Scan(&raw, &id); err != nil {
			return nil, readError(ctx, err)
		}
		command := identity.CommandID(base64.RawURLEncoding.EncodeToString(raw))
		index, known := positions[command]
		if !known || index <= last || !scopeID(id) {
			return nil, identity.UnavailableError{}
		}
		last = index
		receipts = append(receipts, SSOProviderDeletionRevocationReceipt{RevocationCommandID: command, SessionID: id})
	}
	if err := rows.Err(); err != nil {
		return nil, readError(ctx, err)
	}
	return receipts, nil
}

func providerDeletionRevocationBatchSelect(schema string) string {
	return "SELECT wanted.command_id,revoked.session_id" +
		" FROM unnest($2::bytea[]) WITH ORDINALITY AS wanted(command_id,position)" +
		" CROSS JOIN LATERAL (SELECT session_id FROM " + schema + ".session_revocations" +
		" WHERE tenant_id=$1 AND command_id=wanted.command_id AND purpose=$3 LIMIT 1) AS revoked" +
		" ORDER BY wanted.position"
}
