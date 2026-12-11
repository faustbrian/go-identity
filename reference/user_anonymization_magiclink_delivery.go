package reference

import (
	"context"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationMagicLinkDeliveryIndexNamespace is the separate Capability
// migration namespace for the native magic-link delivery origin index.
const UserAnonymizationMagicLinkDeliveryIndexNamespace = capabilitypg.MagicLinkDeliveryIndexMigrationNamespace

// EraseQueuedMagicLink retires one window of queued existing-account magic-link
// messages for the admitted scope. This trusted Go operation is opt-in. Hold
// and errors do not advance the cursor. Unclassified messages stay pending;
// an exhausted window does not acknowledge the delivery consumer.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseQueuedMagicLink(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (deliverypg.UserAnonymizeMagicLinkPayloadResult, error) {
	var zero deliverypg.UserAnonymizeMagicLinkPayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.magicLinkDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseQueuedMagicLink(call, scope, after, limit)
}

func magicLinkDeliveryAnonymizationIndexSource() (migrations.Source, error) {
	return migrations.NewFSSource(ownedMigrationFiles{capabilitypg.MagicLinkDeliveryIndexMigrations()}, ".")
}

// UserAnonymizationMagicLinkDeliveryMigrationSource returns the explicitly
// selected concurrent Capability index source. Apply the Reference transactional
// plan first, then apply this source in the separate magic-link namespace.
func (s StoreSet) UserAnonymizationMagicLinkDeliveryMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.magicLinkDeliveryEnabled {
		return nil, identity.UnavailableError{}
	}
	return magicLinkDeliveryAnonymizationIndexSource()
}

func (s StoreSet) userAnonymizationMagicLinkDeliveryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.magicLinkDeliveryEnabled {
		return catalog, nil
	}
	source, err := magicLinkDeliveryAnonymizationIndexSource()
	if err != nil {
		return nil, err
	}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationMagicLinkDeliveryIndexNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "capability/postgres/identity"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "public", tables: []string{"capability_magic_link_delivery_origins"}}},
	}), nil
}

const userAnonymizationMagicLinkDeliveryStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_magic_link_delivery_origins')
 AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
 AND i.indisvalid AND i.indisready AND i.indislive
 )`

func (s StoreSet) requireUserAnonymizationMagicLinkDeliveryStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, userAnonymizationMagicLinkDeliveryStorageSQL).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
