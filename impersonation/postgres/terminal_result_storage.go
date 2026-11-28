package impersonationpostgres

import (
	"bytes"
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

// readTerminalOriginalGrant reads encrypted intent bound to the exact
// immutable terminal marker, not the current grant version or state.
func (s *Service) readTerminalOriginalGrant(ctx context.Context, b identity.CommandBinding, requester string, markerDigest []byte, terminalAt time.Time) (grantRecord, error) {
	if !validStorageID(requester) || requester == string(b.UserID) || len(markerDigest) != 32 || !storageExactTime(terminalAt.UTC()) {
		return grantRecord{}, storageReadError(ctx)
	}
	g := grantRecord{tenant: b.TenantID, id: impersonation.GrantID(b.RecordID), requester: identity.UserID(requester), target: b.UserID, digest: [32]byte(markerDigest)}
	var digest []byte
	err := s.pool.Raw().QueryRow(ctx, grantRequestOriginalSQL, string(g.tenant), string(g.id), requester, string(g.target)).
		Scan(&digest, &g.payload, &g.requestedAt, &g.expiresAt)
	g.requestedAt, g.expiresAt = g.requestedAt.UTC(), g.expiresAt.UTC()
	if err != nil || !bytes.Equal(digest, g.digest[:]) || !validGrantIntent(g) || !g.requestedAt.Before(g.expiresAt) || terminalAt.Before(g.requestedAt) {
		return grantRecord{}, storageReadError(ctx)
	}
	return g, nil
}

func (s *Service) readTerminalApprovalOrdinals(ctx context.Context, g grantRecord, count int) ([]approvalRecord, error) {
	if count < 1 || count > 32 {
		return nil, storageReadError(ctx)
	}
	rows, err := s.pool.Raw().Query(ctx, configurableRetainedApprovalsSQL, string(g.tenant), string(g.id))
	if err != nil {
		return nil, storageReadError(ctx)
	}
	return decodeRetainedApprovalCount(ctx, rows, g, count)
}

// openTerminalApprovalInputs is for an already-authorized private result,
// never online approval authority or activation evidence.
func (s *Service) openTerminalApprovalInputs(ctx context.Context, g grantRecord, request impersonation.Request, retained []approvalRecord) ([]impersonation.ApprovalInput, error) {
	var inputs []impersonation.ApprovalInput
	for i, approval := range retained {
		actor, err := impersonation.NewActor(g.tenant, approval.approver)
		if err != nil {
			return nil, storageReadError(ctx)
		}
		reason, err := openRevocationApprovalReason(ctx, s.config.Envelopes, g, approval)
		if err != nil {
			return nil, storageReadError(ctx)
		}
		inputs = append(inputs, impersonation.ApprovalInput{GrantID: g.id, ExpectedVersion: uint64(i + 1),
			Request: request, Approver: actor, Reason: reason, At: approval.decidedAt})
	}
	return inputs, nil
}
