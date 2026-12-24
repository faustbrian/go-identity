package postgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// OrganizationDeletionAPIKeyConsumerID is the API-key consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionAPIKeyConsumerID = "identity/apikey"

// OrganizationDeletionScope names one admitted organization deletion and the
// lifecycle event its acknowledgement must cite.
type OrganizationDeletionScope struct {
	TenantID        identity.TenantID
	OrganizationID  apikey.OrganizationID
	CascadeID       identity.CascadeID
	Generation      uint64
	ContractVersion uint32
	EventProfile    identity.LifecycleEventProfileV1
	EventID         string
}

// OrganizationDeletionAPIKeyResult reports whether the organization's keys
// are all revoked. Acknowledgement is valid only when Remaining is false.
type OrganizationDeletionAPIKeyResult struct {
	Remaining       bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// OrganizationDeletionAPIKeyConsumer acknowledges an organization deletion
// once the archive revoker has revoked every key of the organization at its
// current credential epoch. Drain revokes through the existing
// OrganizationArchiveRevoker; Apply runs inside the caller's transaction,
// which also records the acknowledgement with the organization owner, so the
// acknowledgement commits only beside the completed revocation checkpoint.
type OrganizationDeletionAPIKeyConsumer struct {
	revoker *OrganizationArchiveRevoker
	key     identity.LifecycleAcknowledgementEvidenceKey
	now     func() time.Time
}

// NewOrganizationDeletionAPIKeyConsumer borrows the archive revoker without IO.
func NewOrganizationDeletionAPIKeyConsumer(revoker *OrganizationArchiveRevoker, key identity.LifecycleAcknowledgementEvidenceKey) (*OrganizationDeletionAPIKeyConsumer, error) {
	if revoker == nil || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return nil, apikey.ErrInvalid
	}
	return &OrganizationDeletionAPIKeyConsumer{revoker: revoker, key: key, now: time.Now}, nil
}

// Drain revokes the organization's keys at its current credential epoch. It
// is the archive revoker's own idempotent drain.
func (c *OrganizationDeletionAPIKeyConsumer) Drain(ctx context.Context, s OrganizationDeletionScope) (uint64, error) {
	if c == nil || ctx == nil {
		return 0, apikey.ErrInvalid
	}
	return c.revoker.RevokeOrganization(ctx, s.TenantID, s.OrganizationID)
}

// Apply share-locks the organization's completed revocation checkpoint at its
// current credential epoch and seals the applied acknowledgement with that
// epoch as checkpoint. Without a completed checkpoint it reports Remaining:
// run Drain, then Apply again.
func (c *OrganizationDeletionAPIKeyConsumer) Apply(ctx context.Context, tx pgx.Tx, s OrganizationDeletionScope) (OrganizationDeletionAPIKeyResult, error) {
	if c == nil || ctx == nil || tx == nil || s.TenantID != c.revoker.config.TenantID || !scope(string(s.OrganizationID)) || s.Generation == 0 || s.ContractVersion == 0 {
		return OrganizationDeletionAPIKeyResult{}, apikey.ErrInvalid
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return OrganizationDeletionAPIKeyResult{}, apikey.ErrInvalid
	}
	epoch, err := c.revoker.epochs.ObserveCredentialEpoch(ctx, s.TenantID, organization.ID(s.OrganizationID))
	if err != nil {
		return OrganizationDeletionAPIKeyResult{}, identity.UnavailableError{}
	}
	var wire []byte
	err = tx.QueryRow(ctx, `SELECT state FROM identity_api_keys.organization_archive_checkpoints WHERE tenant_id=$1 AND organization_id=$2 AND credential_version=$3::numeric FOR SHARE`, string(s.TenantID), string(s.OrganizationID), decimal(epoch.CredentialVersion)).Scan(&wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return OrganizationDeletionAPIKeyResult{Remaining: true}, nil
	}
	if err != nil {
		return OrganizationDeletionAPIKeyResult{}, nativeError(ctx, err)
	}
	core, err := decodeOrganizationArchiveCore(wire)
	if err != nil || core.CredentialVersion != epoch.CredentialVersion {
		return OrganizationDeletionAPIKeyResult{}, identity.UnavailableError{}
	}
	if !core.Complete {
		return OrganizationDeletionAPIKeyResult{Remaining: true}, nil
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: OrganizationDeletionAPIKeyConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: epoch.CredentialVersion, MutationVersion: core.Version,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: c.now().UnixMicro()}, c.key)
	if err != nil {
		return OrganizationDeletionAPIKeyResult{}, apikey.ErrInvalid
	}
	return OrganizationDeletionAPIKeyResult{Acknowledgement: ack}, nil
}
