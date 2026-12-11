package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const userAnonymizationQueuedDeliveryNamespace = "identity_delivery_user_anonymization"

// UserAnonymizationQueuedDeliveryIndexNamespace owns the concurrent native
// index, separately from the Reference transactional projection history.
const UserAnonymizationQueuedDeliveryIndexNamespace = "identity_delivery_user_anonymization_index"

// UserAnonymizationQueuedDeliveryConfig selects trusted native audit
// attribution. The graph supplies the original frozen delivery contract,
// retention version and the same retained custody profile as delivery.
type UserAnonymizationQueuedDeliveryConfig struct {
	AuditActorID       identity.ActorID
	AuditCorrelationID string
	AuditPolicyID      string
	AuditPolicyVersion uint64
	// EnableExpiredUncertain requires the separate native expiry index and
	// exposes due-only erasure without changing the existing queued operation.
	EnableExpiredUncertain bool
	// EnableSignup selects cleanup of the original queued verification message
	// for accounts created by the native email/password signup profile.
	EnableSignup bool
	// EnableEmailReset selects native queued email/password-reset erasure and
	// requires the separate Capability reset delivery origin index.
	EnableEmailReset bool
	// EnableMagicLink selects queued existing-account magic-link erasure and
	// requires the separate Capability magic-link delivery origin index.
	EnableMagicLink bool
}

func composeUserAnonymizationQueuedDelivery(c StoreConfiguration, pool *database.Pool, crypto *envelope.Service, max time.Duration) (*deliverypg.UserAnonymizePayloadCleaner, error) {
	n := c.UserAnonymization
	if n.QueuedDelivery == nil {
		return nil, nil
	}
	if c.Delivery == nil || !c.Delivery.Enqueue.StateTracking {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_queued_delivery"}
	}
	if n.QueuedDelivery.EnableSignup && c.PasswordSignup == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_signup_delivery"}
	}
	if n.QueuedDelivery.EnableEmailReset && (c.PasswordReset == nil || c.PasswordReset.Native.Request == nil) {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_reset_delivery"}
	}
	if n.QueuedDelivery.EnableMagicLink && c.MagicLink == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_magic_link_delivery"}
	}
	custody, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, err
	}
	audit := n.QueuedDelivery
	return deliverypg.NewUserAnonymizePayloadCleaner(pool, custody, deliverypg.UserAnonymizePayloadConfig{
		MaximumDuration: min(max, 5*time.Second), ConsumerContract: n.ConsumerContracts["identity/delivery"],
		RetentionPolicyVersion: n.RetentionPolicyVersion, AuditActorID: audit.AuditActorID,
		AuditCorrelationID: audit.AuditCorrelationID, AuditPolicyID: audit.AuditPolicyID, AuditPolicyVersion: audit.AuditPolicyVersion,
	})
}

// UserAnonymizationQueuedDeliveryWorker is the direct-Go queued payload
// cleaner for the selected Reference graph. It owns no background work.
type UserAnonymizationQueuedDeliveryWorker struct{ service UserAnonymizationService }

// UserAnonymizationQueuedDelivery returns the explicitly selected worker.
// Execution requires an initialized graph and a scope from trusted dispatch.
func (f FeatureSet) UserAnonymizationQueuedDelivery() (*UserAnonymizationQueuedDeliveryWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.queuedDelivery == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationQueuedDeliveryWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// EraseQueued delegates bounded cleanup for the original admitted scope.
// Its result is not a consumer acknowledgement or account closure.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseQueued(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (deliverypg.UserAnonymizePayloadResult, error) {
	var zero deliverypg.UserAnonymizePayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseQueued(call, scope, limit)
}

// EraseQueuedSignup retires the original queued verification message for the
// admitted account when native signup cleanup is explicitly enabled. It
// preserves the original signup result and does not acknowledge the cascade.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseQueuedSignup(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (deliverypg.UserAnonymizePayloadResult, error) {
	var zero deliverypg.UserAnonymizePayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.signupDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseQueuedSignup(call, scope)
}

func queuedDeliveryAnonymizationMigrations(ctx context.Context) ([]migrations.Migration, error) {
	return (deliverypg.UserAnonymizePayloadMigrationSource{Version: 1, IndexVersion: 2}).Load(ctx)
}

type queuedDeliveryAnonymizationIndexHistory struct{}

func (queuedDeliveryAnonymizationIndexHistory) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := queuedDeliveryAnonymizationMigrations(ctx)
	if err != nil {
		return nil, err
	}
	return steps[1:], nil
}

// UserAnonymizationQueuedDeliveryMigrationSource exposes only the native
// concurrent index. Apply the Reference transactional history first and run
// this source in UserAnonymizationQueuedDeliveryIndexNamespace.
func (s StoreSet) UserAnonymizationQueuedDeliveryMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.queuedDeliveryHistory {
		return nil, identity.UnavailableError{}
	}
	return queuedDeliveryAnonymizationIndexHistory{}, nil
}

func (s StoreSet) userAnonymizationQueuedDeliveryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.userAnonymization.queuedDeliveryHistory {
		return catalog, nil
	}
	const owner ModuleID = "identity/delivery/postgres"
	steps, err := queuedDeliveryAnonymizationMigrations(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: userAnonymizationQueuedDeliveryNamespace, history: steps[:1],
		owners: map[migrations.Version]ModuleID{1: owner},
		guards: []migrationGuard{{version: 1, schema: "identity", functions: []string{"delivery_binding_user"}}},
	}, migrationHistory{
		namespace: UserAnonymizationQueuedDeliveryIndexNamespace, history: steps[1:],
		owners: map[migrations.Version]ModuleID{2: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 2, schema: "identity", tables: []string{"identity_delivery_payload_account"}}},
	}), nil
}

func (s StoreSet) requireUserAnonymizationQueuedDeliveryStorage(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, userAnonymizationQueuedDeliveryStorageSQL).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

// A migration ledger or an index name alone can't establish the bounded
// original-account access path after an interrupted or displaced build.
const userAnonymizationQueuedDeliveryStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class k ON k.oid=i.indexrelid
 JOIN pg_catalog.pg_am am ON am.oid=k.relam AND am.amname='btree'
 WHERE i.indexrelid=pg_catalog.to_regclass('identity.identity_delivery_payload_account')
 AND i.indrelid=pg_catalog.to_regclass('identity.delivery_intents')
 AND i.indisvalid AND i.indisready AND i.indislive AND i.indnkeyatts=5 AND i.indnatts=5
 AND pg_catalog.pg_get_indexdef(i.indexrelid,1,false)='deployment'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,2,false)='tenant_id'
 AND replace(pg_catalog.pg_get_indexdef(i.indexrelid,3,false),'identity.','')='delivery_binding_user(binding_aad)'
 AND i.indcollation[2]='pg_catalog."C"'::regcollation
 AND pg_catalog.pg_get_indexdef(i.indexrelid,4,false)='state'
 AND pg_catalog.pg_get_indexdef(i.indexrelid,5,false)='effect_id'
 AND replace(pg_catalog.pg_get_expr(i.indpred,i.indrelid),'identity.','')='((ciphertext IS NOT NULL) AND (delivery_binding_user(binding_aad) IS NOT NULL))'
)`
