package reference

import (
	"context"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationResetDeliveryIndexNamespace is the separate Capability
// migration namespace for the shared native email reset origin index.
const UserAnonymizationResetDeliveryIndexNamespace = capabilitypg.PasswordResetDeliveryIndexMigrationNamespace

// EraseQueuedEmailReset retires one window of queued native email reset
// deliveries for an admitted account. This trusted Go operation is opt-in.
// Continue with NextAfter while More; hold and error do not advance the cursor.
// Cleanup does not acknowledge the consumer or alter the original request.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseQueuedEmailReset(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (deliverypg.UserAnonymizeResetPayloadResult, error) {
	var zero deliverypg.UserAnonymizeResetPayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.resetDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseQueuedEmailReset(call, scope, after, limit)
}

func resetDeliveryAnonymizationIndexSource() (migrations.Source, error) {
	return migrations.NewFSSource(ownedMigrationFiles{capabilitypg.PasswordResetDeliveryIndexMigrations()}, ".")
}

// UserAnonymizationResetDeliveryMigrationSource returns the explicitly selected
// concurrent Capability index source selected by queued email reset cleanup or
// reset request output history. Apply the Reference transactional plan first,
// then run this source in UserAnonymizationResetDeliveryIndexNamespace.
func (s StoreSet) UserAnonymizationResetDeliveryMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.resetOriginHistorySelected() {
		return nil, identity.UnavailableError{}
	}
	return resetDeliveryAnonymizationIndexSource()
}

func (s StoreSet) userAnonymizationResetDeliveryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.resetOriginHistorySelected() {
		return catalog, nil
	}
	source, err := resetDeliveryAnonymizationIndexSource()
	if err != nil {
		return nil, err
	}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationResetDeliveryIndexNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "capability/postgres/identity"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "public", tables: []string{"capability_password_reset_delivery_origins"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationResetDeliveryStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('public.capability_password_reset_delivery_origins')
 AND i.indrelid=pg_catalog.to_regclass('public.capability_identity_one_use')
 AND i.indisvalid AND i.indisready AND i.indislive
 )`).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}
