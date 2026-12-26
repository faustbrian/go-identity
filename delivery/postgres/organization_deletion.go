package postgres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// OrganizationDeletionDeliveryConsumerID is the delivery consumer's ID in an
// organization deletion manifest.
const OrganizationDeletionDeliveryConsumerID = "identity/delivery"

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

// OrganizationDeletionResult reports one bounded pass. Remaining means this
// pass retired a full batch and more queued payloads may follow; Waiting
// means an invitation payload is already with the provider and cannot be
// erased before its expiry, so the deletion stays pending until a later
// pass. Acknowledgement is valid only when neither is set.
type OrganizationDeletionResult struct {
	Retired         int
	Remaining       bool
	Waiting         bool
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// OrganizationDeletionConfig is trusted composition input. Limit (1..16)
// bounds one pass; EvidenceKey seals the acknowledgements; the audit fields
// attribute the protected delivery transitions to the deletion worker.
type OrganizationDeletionConfig struct {
	EvidenceKey        identity.LifecycleAcknowledgementEvidenceKey
	Limit              int
	AuditActorID       identity.ActorID
	AuditCorrelationID string
	AuditPolicyID      string
	AuditPolicyVersion uint64
}

func (OrganizationDeletionConfig) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "postgres.OrganizationDeletionConfig(redacted)")
}

// OrganizationDeletionDeliveryConsumer retires the payloads of a deleted
// organization's invitation deliveries, so an invitation and its capability
// are never sent or kept, and acknowledges the deletion once none is left.
// Its invitation deliveries are the intents of every invitation send and
// resend command the organization owner recorded, and the deliveries it
// names in organization.invitations and in its resend effects. It runs
// inside the caller's transaction, which must also record the acknowledgement
// with the organization owner. It owns no goroutine.
//
// Each payload is authenticated with the keys that sealed it before it is
// retired, so keep delivery payload envelope and digest keys retained until
// every queued invitation intent sealed with them has expired or settled. A
// payload whose key was retired fails the pass as unavailable, and that
// organization's deletion stays pending.
type OrganizationDeletionDeliveryConsumer struct {
	pool    *database.Pool
	custody *intentStore
	config  OrganizationDeletionConfig
	audit   workerAudit
	now     func() time.Time
}

// NewOrganizationDeletionDeliveryConsumer validates its configuration and
// verifies the delivery and organization invitation storage it reads,
// including organization_command_effects_invitation_delivery. A missing table
// or index is a broken deployment refused as unavailable.
func NewOrganizationDeletionDeliveryConsumer(ctx context.Context, pool *database.Pool, custody *Contributor, c OrganizationDeletionConfig) (*OrganizationDeletionDeliveryConsumer, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || custody == nil || custody.store == nil || custody.store.codec == nil ||
		c.EvidenceKey == (identity.LifecycleAcknowledgementEvidenceKey{}) || c.Limit < 1 || c.Limit > 16 ||
		!workerAuditToken(string(c.AuditActorID)) || !workerAuditToken(c.AuditCorrelationID) || !workerAuditToken(c.AuditPolicyID) || c.AuditPolicyVersion == 0 {
		return nil, delivery.ErrInvalidInput
	}
	consumer := &OrganizationDeletionDeliveryConsumer{pool: pool, custody: custody.store, config: c,
		audit: workerAudit{actor: string(c.AuditActorID), correlation: c.AuditCorrelationID, policy: c.AuditPolicyID, policyVersion: c.AuditPolicyVersion}, now: time.Now}
	if err := consumer.storage(ctx, pool.Raw()); err != nil {
		return nil, err
	}
	return consumer, nil
}

// organizationDeletionDeliveryStorageSQL reports whether the delivery intent
// and processing tables, the organization table and its invitation storage
// with the resend effect column exist, and whether the organization owner's
// invitation delivery index is valid.
const organizationDeletionDeliveryStorageSQL = `SELECT pg_catalog.to_regclass('identity.delivery_intents') IS NOT NULL
 AND pg_catalog.to_regclass('identity.delivery_processing') IS NOT NULL
 AND pg_catalog.to_regclass('organization.organizations') IS NOT NULL
 AND pg_catalog.to_regclass('organization.invitations') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass('organization.command_effects') AND a.attname='delivery_effect_id' AND a.attnum>0 AND NOT a.attisdropped)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid=pg_catalog.to_regclass('organization.organization_command_effects_invitation_delivery')
  AND i.indrelid=pg_catalog.to_regclass('organization.command_effects') AND i.indisvalid AND i.indisready)`

func (c *OrganizationDeletionDeliveryConsumer) storage(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) error {
	var ready bool
	if err := q.QueryRow(ctx, organizationDeletionDeliveryStorageSQL).Scan(&ready); err != nil {
		return organizationDeletionDeliveryError(ctx)
	}
	if !ready {
		return delivery.ErrUnavailable
	}
	return nil
}

// organizationInvitationDeliveries selects the delivery intents of the tenant
// ($2) and organization ($3) invitations: every intent of an invitation send
// or resend command the organization owner recorded, so a send's delivery
// that a later resend replaced in organization.invitations is still found,
// and every delivery effect the owner names. Command IDs are the canonical
// unpadded base64url of the intents' 16-byte command IDs. It is one effect_id
// IN over a UNION, so the planner joins the organization's command effects
// (organization_command_effects_invitation_delivery) to the intents' command
// key and looks the effects up by primary key, never walking the tenant.
const organizationInvitationDeliveries = `effect_id IN (SELECT d.effect_id FROM organization.command_effects e
  JOIN identity.delivery_intents d ON d.deployment=$1 AND d.tenant_id=$2 AND d.command_purpose=e.operation
   AND d.command_id=pg_catalog.decode(pg_catalog.translate(e.command_id,'-_','+/')||'==','base64')
  WHERE e.tenant_id=$2 AND e.organization_id=$3 AND e.operation IN ('identity.organization.invitation-send','identity.organization.invitation.resend')
 UNION SELECT i.delivery_effect_id FROM organization.invitations i WHERE i.tenant_id=$2 AND i.organization_id=$3
 UNION SELECT e.delivery_effect_id FROM organization.command_effects e WHERE e.tenant_id=$2 AND e.organization_id=$3
  AND e.operation='identity.organization.invitation.resend' AND e.delivery_effect_id IS NOT NULL)`

const organizationQueuedPayloadsSQL = `SELECT effect_id,effect_index,binding_aad,envelope_key_id,ciphertext
 FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND (` + organizationInvitationDeliveries + `)
 AND ciphertext IS NOT NULL AND state IN ('planned','retry-wait')
 ORDER BY effect_id LIMIT $4::integer FOR UPDATE`

const organizationExpiredPayloadsSQL = `SELECT effect_id,effect_index,binding_aad,envelope_key_id,ciphertext
 FROM identity.delivery_intents
 WHERE deployment=$1 AND tenant_id=$2 AND (` + organizationInvitationDeliveries + `)
 AND ciphertext IS NOT NULL AND state IN ('submitted','outcome-unknown') AND expires_at<=clock_timestamp()
 ORDER BY effect_id LIMIT $4::integer FOR UPDATE`

const organizationPayloadStateSQL = `SELECT
 EXISTS(SELECT 1 FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND (` + organizationInvitationDeliveries + `) AND ciphertext IS NOT NULL AND state IN ('planned','retry-wait')),
 EXISTS(SELECT 1 FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND (` + organizationInvitationDeliveries + `) AND ciphertext IS NOT NULL AND state IN ('submitted','outcome-unknown')),
 EXISTS(SELECT 1 FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND (` + organizationInvitationDeliveries + `))`

// Apply retires at most Limit payloads of the deleted organization's
// invitation deliveries: a queued one is cancelled (or expired) with its
// payload erased and retry scheduling cleared, and one already with the
// provider is erased once its expiry has passed, each with its protected
// delivery audit transition. When no payload is left it seals the
// acknowledgement with the organization's credential epoch as checkpoint,
// read and share-locked from the organization owner's table, which must show
// the organization archived or deleted, else it is refused as forbidden: applied
// when the organization ever had an invitation delivery, not-applicable when
// it never did. A payload with the provider before its expiry leaves the
// consumer Waiting. The installed storage is verified again, so a dropped
// table fails closed as unavailable. No provider is contacted.
func (c *OrganizationDeletionDeliveryConsumer) Apply(ctx context.Context, tx pgx.Tx, s OrganizationDeletionScope) (OrganizationDeletionResult, error) {
	if ctx == nil || c == nil || tx == nil || !workerAuditToken(string(s.TenantID)) || !workerAuditToken(s.OrganizationID) || s.Generation == 0 || s.ContractVersion == 0 {
		return OrganizationDeletionResult{}, delivery.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return OrganizationDeletionResult{}, delivery.ErrInvalidInput
	}
	if err := c.storage(ctx, tx); err != nil {
		return OrganizationDeletionResult{}, err
	}
	var epoch string
	if err := tx.QueryRow(ctx, `SELECT credential_version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state IN('archived','deleted') FOR SHARE`,
		string(s.TenantID), s.OrganizationID).Scan(&epoch); errors.Is(err, pgx.ErrNoRows) {
		return OrganizationDeletionResult{}, identity.ForbiddenError{}
	} else if err != nil {
		return OrganizationDeletionResult{}, organizationDeletionDeliveryError(ctx)
	}
	checkpoint, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || checkpoint < 2 || strconv.FormatUint(checkpoint, 10) != epoch {
		return OrganizationDeletionResult{}, delivery.ErrUnavailable
	}
	var out OrganizationDeletionResult
	for _, step := range []struct {
		candidates string
		retire     func(context.Context, pgx.Tx, payloadBinding) error
	}{{organizationQueuedPayloadsSQL, c.retireQueued}, {organizationExpiredPayloadsSQL, c.eraseExpired}} {
		batch, err := c.locked(ctx, tx, step.candidates, s, c.config.Limit-out.Retired)
		if err != nil {
			return OrganizationDeletionResult{}, err
		}
		for _, binding := range batch {
			if err := step.retire(ctx, tx, binding); err != nil {
				return OrganizationDeletionResult{}, err
			}
		}
		out.Retired += len(batch)
		if out.Retired == c.config.Limit {
			out.Remaining = true
			return out, nil
		}
	}
	var queued, provider, held bool
	if err := tx.QueryRow(ctx, organizationPayloadStateSQL, c.custody.deployment, string(s.TenantID), s.OrganizationID).Scan(&queued, &provider, &held); err != nil {
		return OrganizationDeletionResult{}, organizationDeletionDeliveryError(ctx)
	}
	if queued {
		out.Remaining = true
		return out, nil
	}
	if provider {
		out.Waiting = true
		return out, nil
	}
	status := identity.LifecycleAcknowledgementNotApplicable
	if held {
		status = identity.LifecycleAcknowledgementApplied
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: s.CascadeID, Generation: s.Generation, ConsumerID: OrganizationDeletionDeliveryConsumerID, ContractVersion: s.ContractVersion,
		EventProfile: s.EventProfile, EventID: s.EventID, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint,
		Status: status, OccurredAtMicroseconds: c.now().UnixMicro()}, c.config.EvidenceKey)
	if err != nil {
		return OrganizationDeletionResult{}, delivery.ErrInvalidInput
	}
	out.Acknowledgement = ack
	return out, nil
}

// locked selects and authenticates up to limit candidate payloads. The
// effect list is not authorization: each payload's native binding must name
// this deployment, tenant and effect.
func (c *OrganizationDeletionDeliveryConsumer) locked(ctx context.Context, tx pgx.Tx, candidates string, s OrganizationDeletionScope, limit int) ([]payloadBinding, error) {
	if limit < 1 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, candidates, c.custody.deployment, string(s.TenantID), s.OrganizationID, int32(limit)) // #nosec G115 -- limit is at most 16.
	if err != nil {
		return nil, attemptFailure(ctx, err)
	}
	defer rows.Close()
	var batch []payloadBinding
	for rows.Next() {
		var effect string
		var index int32
		var aad []byte
		var envelope kernel.DeliveryEnvelope
		if err := rows.Scan(&effect, &index, &aad, &envelope.KeyID, &envelope.Ciphertext); err != nil || index < 0 || index > math.MaxUint16 {
			clear(envelope.Ciphertext)
			return nil, delivery.ErrUnavailable
		}
		envelope.EffectIndex = uint16(index) // #nosec G115 -- bounded above.
		binding, err := c.custody.codec.restore(aad, envelope)
		clear(envelope.Ciphertext)
		if err != nil || binding.Deployment != c.custody.deployment || binding.Command.TenantID != s.TenantID || binding.Intent.EffectID != effect || binding.NoOpEquivalent {
			return nil, delivery.ErrUnavailable
		}
		batch = append(batch, binding)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, attemptFailure(ctx, err)
	}
	return batch, nil
}

func (c *OrganizationDeletionDeliveryConsumer) retireQueued(ctx context.Context, tx pgx.Tx, b payloadBinding) error {
	var state string
	if err := tx.QueryRow(ctx, eraseQueuedPayloadSQL, b.Deployment, string(b.Command.TenantID), b.Intent.EffectID).Scan(&state); err != nil {
		return attemptFailure(ctx, err)
	}
	if _, err := tx.Exec(ctx, eraseQueuedProcessingSQL, b.Deployment, string(b.Command.TenantID), b.Intent.EffectID); err != nil {
		return attemptFailure(ctx, err)
	}
	transition := identity.DeliverySecurityCancelled
	if state == "expired" {
		transition = identity.DeliverySecurityExpired
	}
	return c.audit.stage(ctx, tx, b.Deployment, b, transition)
}

func (c *OrganizationDeletionDeliveryConsumer) eraseExpired(ctx context.Context, tx pgx.Tx, b payloadBinding) error {
	var effect string
	if err := tx.QueryRow(ctx, eraseExpiredPayloadSQL, b.Deployment, string(b.Command.TenantID), b.Intent.EffectID).Scan(&effect); err != nil {
		return attemptFailure(ctx, err)
	}
	if _, err := tx.Exec(ctx, clearExpiredPayloadRetrySQL, b.Deployment, string(b.Command.TenantID), effect); err != nil {
		return attemptFailure(ctx, err)
	}
	return c.audit.stage(ctx, tx, b.Deployment, b, identity.DeliverySecurityPayloadErased)
}

func organizationDeletionDeliveryError(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return delivery.ErrUnavailable
}
