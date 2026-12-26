package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// userAnonymizationOAuthProxyState holds the always-composed proxy consumer:
// applied when the preview retains account associations, not-applicable
// otherwise, with its owner application either way.
type userAnonymizationOAuthProxyState struct {
	schema      string
	retained    bool
	native      *oauthpg.ProxyPreviewAnonymization
	application *kernel.UserAnonymizeOAuthProxyApplication
}

// UserAnonymizationOAuthProxyWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationOAuthProxyWorker struct{ service UserAnonymizationService }

// UserAnonymizationOAuthProxy returns the selected Go worker. It cannot run
// until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationOAuthProxy() (*UserAnonymizationOAuthProxyWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.oauthProxy == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationOAuthProxyWorker{service: UserAnonymizationService(f)}, nil
}

// Complete records the proxy consumer's sole signed acknowledgement for the
// original scope from trusted dispatch. The pseudonymous associations stay
// unchanged; a hold records nothing unless the acknowledgement exists.
func (w *UserAnonymizationOAuthProxyWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (oauthpg.UserAnonymizationResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	defer done()
	if err := state.requireAssociationStorage(call, w.service.state.pool); err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	return state.native.Complete(call, scope)
}

// AcknowledgementStatus authenticates the original acknowledgement for the
// exact trusted scope.
func (w *UserAnonymizationOAuthProxyWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (oauthpg.UserAnonymizationResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizationResult{}, err
	}
	defer done()
	return state.native.Status(call, scope)
}

// ApplyToOwner records the original signed acknowledgement with the identity
// owner. It neither changes custody nor finalizes the account.
func (w *UserAnonymizationOAuthProxyWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOAuthProxy, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOAuthProxy{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationOAuthProxyWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOAuthProxy, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOAuthProxy{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.application.Status(call, scope))
}

func (w *UserAnonymizationOAuthProxyWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationOAuthProxyState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.oauthProxy == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.oauthProxy, nil
}

// composeUserAnonymizationOAuthProxy selects the applied variant exactly when
// the preview retains account associations.
func composeUserAnonymizationOAuthProxy(c StoreConfiguration, d ReferenceDependencies, maximum time.Duration) (*userAnonymizationOAuthProxyState, error) {
	n := c.UserAnonymization
	keys := n.OAuthProxy
	if keys == nil {
		return nil, nil
	}
	state := &userAnonymizationOAuthProxyState{schema: c.SocialOAuth.Schema, retained: c.OAuthProxyPreview.Native.RetainAccountAssociation}
	config := oauthpg.UserAnonymizationConfig{
		Schema: state.schema, ConsumerContract: n.ConsumerContracts["identity/oauth/proxy"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys, MaximumDuration: min(maximum, time.Minute),
	}
	construct, _ := oauthProxyAnonymizationVariant(state.retained)
	native, err := construct(d.PostgreSQL, config)
	if err != nil {
		return nil, err
	}
	application, err := kernel.NewUserAnonymizeOAuthProxyApplication(d.PostgreSQL, kernel.UserAnonymizeOAuthProxyApplicationConfig{
		ConsumerContract: n.ConsumerContracts["identity/oauth/proxy"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, err
	}
	state.native, state.application = native, application
	return state, nil
}

// oauthProxyAnonymizationVariant selects the applied consumer exactly when the
// preview retains account associations, and otherwise the not-applicable one,
// with the acknowledgement status each records.
func oauthProxyAnonymizationVariant(retained bool) (func(*database.Pool, oauthpg.UserAnonymizationConfig) (*oauthpg.ProxyPreviewAnonymization, error), identity.LifecycleAcknowledgementStatus) {
	if retained {
		return oauthpg.NewProxyPreviewAnonymization, identity.LifecycleAcknowledgementApplied
	}
	return oauthpg.NewProxyPreviewAnonymizationNotApplicable, identity.LifecycleAcknowledgementNotApplicable
}

// oauthProxyUserAnonymizationMigrationCatalog installs the proxy consumer's
// acknowledgement history after the kernel cascade. A retaining preview's
// association table stays operator-owned, as oauth_proxy_unlink_retirement.md
// documents; requireAssociationStorage checks it instead.
func (s StoreSet) oauthProxyUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	p := s.state.features.userAnonymization.oauthProxy
	if p == nil {
		return catalog, nil
	}
	steps, err := (oauthpg.ProxyPreviewAnonymizationMigrationSource{Schema: p.schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_social_proxy_user_anonymization", history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/oauth/postgres"},
		guards: []migrationGuard{{version: 1, schema: p.schema, tables: []string{"proxy_user_anonymize_acknowledgements"}}}}), nil
}

// requireAssociationStorage refuses the applied consumer, at startup and
// before each completion, unless the operator-installed association table has
// exactly the ProxyPreviewAssociationMigrationSource shape, so a missing or
// different table fails closed instead of erroring inside the cascade.
func (p *userAnonymizationOAuthProxyState) requireAssociationStorage(ctx context.Context, pool *database.Pool) error {
	if p == nil || !p.retained {
		return nil
	}
	if pool == nil || pool.Raw() == nil {
		return identity.UnavailableError{}
	}
	var ready bool
	if err := pool.Raw().QueryRow(ctx, oauthProxyAssociationStorageSQL, p.schema).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

const oauthProxyAssociationStorageSQL = `WITH association AS (
 SELECT pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.proxy_preview_account_associations') AS relation
), wanted(name,kind) AS (VALUES
 ('tenant_id','identity.directory_id'),('flow_id','identity.directory_id'),
 ('origin_command_id','bytea'),('callback_command_id','bytea'),
 ('user_id','identity.directory_id'),('account_id','identity.directory_id'),
 ('account_version','identity.version'),('social_link_version','identity.version'),
 ('preparation_generation','identity.version'))
SELECT c.relation IS NOT NULL
 AND (SELECT count(*) FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.relation AND a.attnum>0 AND NOT a.attisdropped)=(SELECT count(*) FROM wanted)
 AND NOT EXISTS (SELECT 1 FROM wanted w WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
  WHERE a.attrelid=c.relation AND a.attname=w.name AND a.attnum>0 AND NOT a.attisdropped AND a.attnotnull
   AND a.atttypid=pg_catalog.to_regtype(w.kind)))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid=c.relation AND k.contype='p' AND k.convalidated
  AND (SELECT array_agg(a.attname::text ORDER BY u.ordinality) FROM unnest(k.conkey) WITH ORDINALITY u(attnum,ordinality)
   JOIN pg_catalog.pg_attribute a ON a.attrelid=c.relation AND a.attnum=u.attnum)=ARRAY['tenant_id','flow_id'])
FROM association c`
