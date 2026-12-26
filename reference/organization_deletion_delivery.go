package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

// organizationDeletionDelivery holds the identity/delivery consumer's
// selection. The consumer verifies its storage when built, so it is built in
// each reconcile, after migration.
type organizationDeletionDelivery struct {
	custody *deliverypg.Contributor
	config  deliverypg.OrganizationDeletionConfig
}

// composeOrganizationDeletionDelivery selects the identity/delivery consumer
// when the manifest composes it. It retires the deleted organization's
// invitation payloads with their protected delivery audit transitions, so it
// requires delivery state tracking, the custody profile the invitations were
// planned with, and its closure keys and audit attribution, whose identifiers
// are 1..64 of [A-Za-z0-9_-]: misconfiguration fails startup, not every
// reconcile.
//
// The consumer authenticates each payload it retires with its sealing keys:
// keep delivery payload envelope and digest keys retained until every queued
// invitation intent sealed with them has expired or settled. A retired key
// leaves that organization's deletion pending.
func composeOrganizationDeletionDelivery(c StoreConfiguration, keys envelope.KeyProvider, composed []string, d OrganizationDeletionClosureConfiguration) (*organizationDeletionDelivery, error) {
	if !slices.Contains(composed, deliverypg.OrganizationDeletionDeliveryConsumerID) {
		return nil, nil
	}
	if c.Delivery == nil || !c.Delivery.Enqueue.StateTracking || keys == nil || d.DeliveryEvidenceKey == (identity.LifecycleAcknowledgementEvidenceKey{}) || d.DeliveryBatchLimit < 1 || d.DeliveryBatchLimit > 16 ||
		!deliveryAuditToken(string(d.DeliveryAuditActorID)) || !deliveryAuditToken(d.DeliveryAuditCorrelationID) || !deliveryAuditToken(d.DeliveryAuditPolicyID) || d.DeliveryAuditPolicyVersion == 0 {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_delivery"}
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_delivery"}
	}
	custody, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_organization_deletion_delivery"}
	}
	return &organizationDeletionDelivery{custody: custody, config: deliverypg.OrganizationDeletionConfig{EvidenceKey: d.DeliveryEvidenceKey, Limit: d.DeliveryBatchLimit,
		AuditActorID: d.DeliveryAuditActorID, AuditCorrelationID: d.DeliveryAuditCorrelationID, AuditPolicyID: d.DeliveryAuditPolicyID, AuditPolicyVersion: d.DeliveryAuditPolicyVersion}}, nil
}

// deliveryAuditToken reports whether s is a delivery audit identifier the
// consumer accepts: 1..64 of [A-Za-z0-9_-].
func deliveryAuditToken(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// reconcileDelivery runs the identity/delivery consumer until it
// acknowledges, each pass in its own transaction with the acknowledgement it
// seals. A payload still with the provider before its expiry, or a run out of
// passes, leaves the deletion pending for a later reconcile.
func (d *organizationDeletionState) reconcileDelivery(ctx context.Context, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string, acknowledged func(string) bool) error {
	if d.delivery == nil || !slices.Contains(d.reconciled, deliverypg.OrganizationDeletionDeliveryConsumerID) || acknowledged(deliverypg.OrganizationDeletionDeliveryConsumerID) {
		return nil
	}
	consumer, err := deliverypg.NewOrganizationDeletionDeliveryConsumer(ctx, d.pool, d.delivery.custody, d.delivery.config)
	if err != nil {
		return err
	}
	scope := deliverypg.OrganizationDeletionScope{TenantID: d.tenant, OrganizationID: string(r.OrganizationID), CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ContractVersion: 1, EventProfile: profile, EventID: event}
	for pass := 0; pass < maximumSessionPasses; pass++ {
		var got deliverypg.OrganizationDeletionResult
		if err = pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
			got, err = consumer.Apply(ctx, tx, scope)
			if err != nil || !got.Acknowledgement.Valid() {
				return err
			}
			return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, got.Acknowledgement)
		}); err != nil {
			return err
		}
		if got.Acknowledgement.Valid() || got.Waiting || !got.Remaining {
			return nil
		}
	}
	return nil
}

// OrganizationDeletionDeliveryMigrationNamespace is the native-only history
// of the organization owner's invitation delivery index the identity/delivery
// organization deletion consumer reads.
const OrganizationDeletionDeliveryMigrationNamespace = "identity_organization_invitation_delivery"

// OrganizationDeletionDeliveryMigrationSource returns the concurrent
// invitation delivery index migration a graph composing the identity/delivery
// deletion consumer requires. Apply it with the native runner under
// OrganizationDeletionDeliveryMigrationNamespace, outside any transaction,
// after the Reference histories and before readiness.
func (s StoreSet) OrganizationDeletionDeliveryMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.organization == nil || f.organization.deletion == nil || f.organization.deletion.delivery == nil {
		return nil, identity.UnavailableError{}
	}
	return organizationpg.InvitationDeliveryIndexMigrationSource{Version: 1}, nil
}

func (s StoreSet) organizationDeletionDeliveryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features.organization.deletion.delivery == nil {
		return catalog, nil
	}
	index, err := (organizationpg.InvitationDeliveryIndexMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: OrganizationDeletionDeliveryMigrationNamespace, history: index,
		owners: map[migrations.Version]ModuleID{1: "organization/postgres"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "organization", tables: []string{"organization_command_effects_invitation_delivery"}}},
	}), nil
}
