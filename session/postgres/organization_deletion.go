package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// OrganizationDeletionSessionConsumerID is the session consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionSessionConsumerID = "identity/session"

// OrganizationDeletionScope names one admitted organization deletion and the
// lifecycle event its acknowledgement must cite.
type OrganizationDeletionScope struct {
	TenantID        identity.TenantID
	OrganizationID  string
	CascadeID       identity.CascadeID
	Generation      uint64
	ContractVersion uint32
	EventProfile    identity.LifecycleEventProfileV1
	EventID         string
}

// OrganizationDeletionSessionResult reports one bounded pass. Revoked names
// the sessions this pass revoked, for cache invalidation. Acknowledgement is
// valid only when Remaining is false.
type OrganizationDeletionSessionResult struct {
	Revoked         []string
	Remaining       bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// OrganizationDeletionSessionConsumerConfig is trusted composition input.
// Limit bounds one pass; EvidenceKey seals this consumer's acknowledgements.
type OrganizationDeletionSessionConsumerConfig struct {
	Repository  Config
	EvidenceKey identity.LifecycleAcknowledgementEvidenceKey
	Limit       int
}

// OrganizationDeletionSessionConsumer revokes the active sessions that selected
// a deleted organization and acknowledges the deletion once none remain. It
// runs inside the caller's transaction, which must also record the
// acknowledgement with the organization owner, so the revocation and the
// acknowledgement commit together. It owns no goroutine.
type OrganizationDeletionSessionConsumer struct {
	repository *Repository
	key        identity.LifecycleAcknowledgementEvidenceKey
	limit      int
	now        func() time.Time
}

// NewOrganizationDeletionSessionConsumer validates its configuration without IO.
func NewOrganizationDeletionSessionConsumer(pool *database.Pool, c OrganizationDeletionSessionConsumerConfig) (*OrganizationDeletionSessionConsumer, error) {
	if c.EvidenceKey == (identity.LifecycleAcknowledgementEvidenceKey{}) || c.Limit < 1 || c.Limit > 1000 {
		return nil, identity.InvalidInputError{Field: "session_organization_deletion"}
	}
	repository, err := NewRepository(pool, c.Repository)
	if err != nil {
		return nil, err
	}
	return &OrganizationDeletionSessionConsumer{repository: repository, key: c.EvidenceKey, limit: c.Limit, now: time.Now}, nil
}

// Apply revokes at most Limit active sessions whose active organization is the
// deleted one. When none remain it seals the applied acknowledgement with the
// organization's credential epoch as its checkpoint, read and share-locked in
// the same transaction from the organization owner's table in this database:
// archive and deletion each advance it, so every session bound to an earlier
// epoch is already refused by the active authority check. Otherwise the
// caller runs another pass. A session refresh rotates the same, still active
// session after its authority is revalidated, so a revoked session cannot
// refresh into a new one.
func (c *OrganizationDeletionSessionConsumer) Apply(ctx context.Context, tx pgx.Tx, s OrganizationDeletionScope) (OrganizationDeletionSessionResult, error) {
	if ctx == nil || c == nil || tx == nil || !scopeID(string(s.TenantID)) || !scopeID(s.OrganizationID) || s.Generation == 0 || s.ContractVersion == 0 {
		return OrganizationDeletionSessionResult{}, identity.InvalidInputError{Field: "session_organization_deletion_scope"}
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return OrganizationDeletionSessionResult{}, identity.InvalidInputError{Field: "session_organization_deletion_scope"}
	}
	schema := c.repository.schema
	rows, err := tx.Query(ctx, `UPDATE `+schema+`.sessions s SET state='revoked'
FROM (SELECT tenant_id,session_id FROM `+schema+`.sessions WHERE tenant_id=$1 AND state='active' AND record->'Authority'->>'ActiveOrganizationID'=$2 AND record->'Authority'->>'ActiveOrganizationID'<>'' ORDER BY session_id LIMIT $3 FOR UPDATE) selected
WHERE s.tenant_id=selected.tenant_id AND s.session_id=selected.session_id RETURNING s.session_id`, string(s.TenantID), s.OrganizationID, c.limit)
	if err != nil {
		return OrganizationDeletionSessionResult{}, readError(ctx, err)
	}
	var out OrganizationDeletionSessionResult
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return OrganizationDeletionSessionResult{}, readError(ctx, err)
		}
		out.Revoked = append(out.Revoked, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return OrganizationDeletionSessionResult{}, readError(ctx, err)
	}
	if len(out.Revoked) == c.limit {
		var remaining bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM `+schema+`.sessions WHERE tenant_id=$1 AND state='active' AND record->'Authority'->>'ActiveOrganizationID'=$2 AND record->'Authority'->>'ActiveOrganizationID'<>'')`, string(s.TenantID), s.OrganizationID).Scan(&remaining); err != nil {
			return OrganizationDeletionSessionResult{}, readError(ctx, err)
		}
		if remaining {
			out.Remaining = true
			return out, nil
		}
	}
	var epoch string
	err = tx.QueryRow(ctx, `SELECT credential_version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state IN('archived','deleted') FOR SHARE`, string(s.TenantID), s.OrganizationID).Scan(&epoch)
	if err != nil {
		return OrganizationDeletionSessionResult{}, readError(ctx, err)
	}
	checkpoint, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || checkpoint < 2 || strconv.FormatUint(checkpoint, 10) != epoch {
		return OrganizationDeletionSessionResult{}, identity.UnavailableError{}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: OrganizationDeletionSessionConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: c.now().UnixMicro()}, c.key)
	if err != nil {
		return OrganizationDeletionSessionResult{}, identity.InvalidInputError{Field: "session_organization_deletion_acknowledgement"}
	}
	out.Acknowledgement = ack
	return out, nil
}

// RevokedSessions pages, in session order after after, the revoked sessions
// whose active organization is the deleted one, for cache invalidation. It
// reads the primary only and is safe to repeat.
func (c *OrganizationDeletionSessionConsumer) RevokedSessions(ctx context.Context, s OrganizationDeletionScope, after string, limit int) ([]string, error) {
	if ctx == nil || c == nil || !scopeID(string(s.TenantID)) || !scopeID(s.OrganizationID) || limit < 1 || limit > 1000 || after != "" && !scopeID(after) {
		return nil, identity.InvalidInputError{Field: "session_organization_deletion_scope"}
	}
	rows, err := c.repository.pool.Raw().Query(ctx, `SELECT session_id FROM `+c.repository.schema+`.sessions WHERE tenant_id=$1 AND state='revoked' AND record->'Authority'->>'ActiveOrganizationID'=$2 AND record->'Authority'->>'ActiveOrganizationID'<>'' AND session_id>$3 ORDER BY session_id LIMIT $4`, string(s.TenantID), s.OrganizationID, after, limit)
	if err != nil {
		return nil, readError(ctx, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, readError(ctx, err)
		}
		out = append(out, id)
	}
	if err = rows.Err(); err != nil {
		return nil, readError(ctx, err)
	}
	return out, nil
}
