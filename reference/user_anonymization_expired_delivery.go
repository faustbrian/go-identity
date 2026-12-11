package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationExpiredDeliveryIndexNamespace owns the concurrent native
// expiry index, after the Reference transactional original-account projection.
const UserAnonymizationExpiredDeliveryIndexNamespace = "identity_delivery_user_expiry_index"

// EraseExpiredUncertain erases expired in-flight message ciphertext for the
// original admitted account when this operation is explicitly selected. It
// preserves provider outcomes, reconciliation evidence and original receipts.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseExpiredUncertain(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (deliverypg.UserAnonymizeExpiredPayloadResult, error) {
	var zero deliverypg.UserAnonymizeExpiredPayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.expiredDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseExpiredUncertain(call, scope, limit)
}

func expiredDeliveryAnonymizationIndexSource() deliverypg.UserAnonymizeExpiredPayloadMigrationSource {
	return deliverypg.UserAnonymizeExpiredPayloadMigrationSource{Version: 1}
}

// UserAnonymizationExpiredDeliveryMigrationSource exposes only the native
// concurrent expiry index. Apply the Reference transactional history first
// and run this source in UserAnonymizationExpiredDeliveryIndexNamespace.
func (s StoreSet) UserAnonymizationExpiredDeliveryMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.expiredDeliveryHistory {
		return nil, identity.UnavailableError{}
	}
	return expiredDeliveryAnonymizationIndexSource(), nil
}

func (s StoreSet) userAnonymizationExpiredDeliveryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.expiredDeliveryHistory {
		return catalog, nil
	}
	const owner ModuleID = "identity/delivery/postgres"
	steps, err := expiredDeliveryAnonymizationIndexSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationExpiredDeliveryIndexNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "identity", tables: []string{"identity_delivery_expired_payload_account"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationExpiredDeliveryStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, userAnonymizationExpiredDeliveryStorageSQL).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// The expiry-ordered account index is a separate access path. A queued
// index cannot justify scanning an account's unexpired in-flight history.
const userAnonymizationExpiredDeliveryStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
 JOIN pg_catalog.pg_am am ON am.oid=k.relam AND am.amname='btree'
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.identity_delivery_expired_payload_account')
 AND i.indrelid=pg_catalog.to_regclass('identity.delivery_intents')
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts=5 AND i.indnatts=5
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,false)='deployment'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,false)='tenant_id'
 AND replace(pg_catalog.pg_get_indexdef(i.indexrelid,3,false),'identity.','')='delivery_binding_user(binding_aad)'
 AND i.indcollation[2]='pg_catalog."C"'::regcollation
 AND pg_catalog.pg_get_indexdef(i.indexrelid,4,false)='expires_at'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,5,false)='effect_id'
 AND replace(pg_catalog.pg_get_expr(i.indpred,i.indrelid),'identity.','')=
     $predicate$((ciphertext IS NOT NULL) AND (delivery_binding_user(binding_aad) IS NOT NULL) AND (state = ANY (ARRAY['submitted'::text, 'outcome-unknown'::text])))$predicate$
)`
