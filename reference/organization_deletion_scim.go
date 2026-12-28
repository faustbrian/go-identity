package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/jackc/pgx/v5"
)

// reconcileSCIM observes the composed scim and scim/organization consumers
// that have not acknowledged. Each reads the deleted organization's SCIM
// connections in its own transaction and, once none blocks it, records its
// acknowledgement there. A connection that is not deleted keeps its consumer
// pending: the connection deletion cascade alone deletes connections.
func (d *organizationDeletionState) reconcileSCIM(ctx context.Context, f FeatureSet, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string, acknowledged func(string) bool) error {
	feats := f.state.features
	// Managed connection storage is composed exactly when the managed SCIM
	// histories are, the predicate managedSCIMReadMigrationCatalog installs by.
	managed := feats.httpManagedSCIMRead != nil || feats.httpManagedSCIMCreate != nil || feats.httpManagedSCIMUsers != nil || feats.httpManagedSCIMConnectionReconcile != nil || feats.scimDeletionHistory != 0
	if d.scimCascade != nil && (!acknowledged(scimpg.OrganizationDeletionSCIMConsumerID) || !acknowledged(scimpg.OrganizationDeletionOrganizationConsumerID)) {
		// Delete the organization's connections first, in their own
		// transactions; the observers below then find them deleted.
		if err := d.scimCascade.drive(ctx, d, r); err != nil {
			return err
		}
	}
	scope := scimpg.OrganizationDeletionScope{TenantID: d.tenant, OrganizationID: string(r.OrganizationID), CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ContractVersion: 1, EventProfile: profile, EventID: event}
	for _, consumer := range []struct {
		id  string
		key identity.LifecycleAcknowledgementEvidenceKey
	}{{scimpg.OrganizationDeletionSCIMConsumerID, d.keys.SCIMEvidenceKey}, {scimpg.OrganizationDeletionOrganizationConsumerID, d.keys.SCIMOrganizationEvidenceKey}} {
		if !slices.Contains(d.reconciled, consumer.id) || acknowledged(consumer.id) {
			continue
		}
		observer, err := scimpg.NewOrganizationDeletionConsumer(ctx, d.pool, scimpg.OrganizationDeletionConfig{Consumer: consumer.id, Managed: managed, EvidenceKey: consumer.key, Limit: d.keys.SCIMBatchLimit})
		if err != nil {
			return err
		}
		if err = pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
			got, err := observer.Apply(ctx, tx, scope)
			if err != nil || len(got.Pending) != 0 {
				return err
			}
			return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, got.Acknowledgement)
		}); err != nil {
			return err
		}
	}
	return nil
}

// OrganizationDeletionWaivers returns the privacy administrator's waiver
// owner selected by OrganizationConfiguration.Deletion: the legal-hold
// profile's membership-free administrator, authorized for
// organization.deletion-waiver, waives an external consumer's unsupported
// external delete named by its acknowledgement digest. The deletion then
// closes as completed locally with an external limitation. It performs no IO;
// no HTTP route reaches it.
func (f FeatureSet) OrganizationDeletionWaivers() (*organizationpg.DeletionWaiverService, error) {
	d, err := f.organizationDeletion()
	if err != nil {
		return nil, err
	}
	return d.waivers, nil
}
