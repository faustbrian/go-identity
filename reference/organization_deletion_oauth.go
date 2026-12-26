package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/jackc/pgx/v5"
)

// organizationDeletionOAuth holds the OAuth server deletion consumers'
// selections. Consumers verify their schema when built, so they are built in
// each reconcile, after migration.
type organizationDeletionOAuth struct {
	// server lists one oauth-server sweep per composed OAuth schema. A schema
	// no longer composed at all cannot be swept, the same limit as the
	// retained organization exchange history.
	server []oauthpg.OrganizationDeletionConfig
	// oidc is the oauth-server/oidc consumer, which holds no organization
	// grant; nil when it is not composed.
	oidc *oauthpg.OrganizationDeletionConfig
	// apiKeyIndexes and membershipIndexes name the schemas whose organization
	// grant storage gets the consumer's read index.
	apiKeyIndexes, membershipIndexes []string
}

// composeOrganizationDeletionOAuth selects the OAuth server consumers the
// manifest composes. The oauth-server consumer sweeps every composed OAuth
// schema, requiring the API-key storage in the organization exchange schema
// (selected, or retained after the owner was disabled) and the membership
// storage in the session-access schema when membership is selected.
func composeOrganizationDeletionOAuth(c StoreConfiguration, profiles referenceWorkflowProfiles, composed []string, d OrganizationDeletionClosureConfiguration) (organizationDeletionOAuth, error) {
	var out organizationDeletionOAuth
	zero := identity.LifecycleAcknowledgementEvidenceKey{}
	server, oidc := slices.Contains(composed, oauthpg.OrganizationDeletionOAuthServerConsumerID), slices.Contains(composed, oauthpg.OrganizationDeletionOIDCConsumerID)
	if !server && !oidc {
		return out, nil
	}
	if server && d.OAuthServerEvidenceKey == zero || oidc && d.OIDCEvidenceKey == zero || d.OAuthBatchLimit < 1 || d.OAuthBatchLimit > 1000 {
		return out, identity.InvalidInputError{Field: "reference_organization_deletion_oauth"}
	}
	schemas := organizationDeletionOAuthSchemas(c, profiles)
	if len(schemas) == 0 {
		return out, identity.InvalidInputError{Field: "reference_organization_deletion_oauth"}
	}
	if server {
		// The consumer is storage-driven: it sweeps every composed OAuth
		// schema, since a feature deselected later leaves its grants in place,
		// and the flags only require the storage of the features selected now.
		session := ""
		if p := profiles.oauthSessionAccess; p != nil {
			session = p.Schema
		}
		organizationKeys := ""
		if p := c.OAuthOrganizationAPIKeyExchange; p != nil {
			organizationKeys = p.Schema
		}
		retained := c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema
		membership := profiles.oauthSessionAccessMembership != nil
		for _, schema := range schemas {
			keys := schema == organizationKeys || schema == retained
			members := membership && schema == session
			out.server = append(out.server, oauthpg.OrganizationDeletionConfig{Schema: schema, Consumer: oauthpg.OrganizationDeletionOAuthServerConsumerID, APIKeyExchange: keys, Membership: members, EvidenceKey: d.OAuthServerEvidenceKey, Limit: d.OAuthBatchLimit})
			if keys {
				out.apiKeyIndexes = append(out.apiKeyIndexes, schema)
			}
			if members {
				out.membershipIndexes = append(out.membershipIndexes, schema)
			}
		}
	}
	if oidc {
		out.oidc = &oauthpg.OrganizationDeletionConfig{Schema: schemas[0], Consumer: oauthpg.OrganizationDeletionOIDCConsumerID, EvidenceKey: d.OIDCEvidenceKey, Limit: d.OAuthBatchLimit}
	}
	return out, nil
}

// organizationDeletionOAuthSchemas lists the composed OAuth server schemas in a
// fixed order.
func organizationDeletionOAuthSchemas(c StoreConfiguration, profiles referenceWorkflowProfiles) []string {
	var out []string
	add := func(schema string) {
		if schema != "" && !slices.Contains(out, schema) {
			out = append(out, schema)
		}
	}
	if p := c.OAuthConfidentialOIDC; p != nil {
		add(p.Schema)
	}
	if p := c.OAuthPublicOIDC; p != nil {
		add(p.Schema)
	}
	if p := c.OAuthOrganizationAPIKeyExchange; p != nil {
		add(p.Schema)
	}
	add(c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema)
	if p := profiles.oauthSessionAccess; p != nil {
		add(p.Schema)
	}
	if p := c.OAuthUserAPIKeyExchange; p != nil {
		add(p.Schema)
	}
	if p := c.OAuthWorkload; p != nil {
		add(p.Schema)
	}
	if p := c.OAuthDevice; p != nil {
		add(p.Schema)
	}
	return out
}

// reconcileOAuth runs each composed OAuth server consumer that has not
// acknowledged. The oauth-server consumer revokes in bounded passes in every
// selected schema; each pass commits its revocation. Once every schema
// reports nothing left, it records one acknowledgement: the applied one when
// any schema held an organization grant, else not-applicable. A consumer that
// runs out of passes leaves the deletion pending for the next reconcile.
func (d *organizationDeletionState) reconcileOAuth(ctx context.Context, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string, acknowledged func(string) bool) error {
	scope := oauthpg.OrganizationDeletionScope{TenantID: d.tenant, OrganizationID: string(r.OrganizationID), CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, ContractVersion: 1, EventProfile: profile, EventID: event}
	consumers := map[string][]oauthpg.OrganizationDeletionConfig{oauthpg.OrganizationDeletionOAuthServerConsumerID: d.oauth.server}
	if d.oauth.oidc != nil {
		consumers[oauthpg.OrganizationDeletionOIDCConsumerID] = []oauthpg.OrganizationDeletionConfig{*d.oauth.oidc}
	}
	for _, id := range []string{oauthpg.OrganizationDeletionOAuthServerConsumerID, oauthpg.OrganizationDeletionOIDCConsumerID} {
		configs := consumers[id]
		if len(configs) == 0 || !slices.Contains(d.reconciled, id) || acknowledged(id) {
			continue
		}
		var chosen identity.LifecycleAcknowledgementV1
		for _, config := range configs {
			consumer, err := oauthpg.NewOrganizationDeletionConsumer(ctx, d.pool, config)
			if err != nil {
				return err
			}
			var ack identity.LifecycleAcknowledgementV1
			for pass := 0; !ack.Valid(); pass++ {
				if pass == maximumSessionPasses {
					return nil
				}
				if err = pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
					got, err := consumer.Apply(ctx, tx, scope)
					if err != nil || got.Remaining {
						return err
					}
					ack = got.Acknowledgement
					return nil
				}); err != nil {
					return err
				}
			}
			if !chosen.Valid() || ack.Record().Status == identity.LifecycleAcknowledgementApplied {
				chosen = ack
			}
		}
		if err := pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
			return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, chosen)
		}); err != nil {
			return err
		}
	}
	return nil
}

// OrganizationDeletionOAuthMigrationNamespace prefixes the native-only
// histories of the indexes the oauth-server organization deletion consumer
// reads organization grant storage through, one per schema and index.
const OrganizationDeletionOAuthMigrationNamespace = "oauth_organization_deletion"

// OrganizationDeletionOAuthMigration is one native-only index history: apply
// Source with the native runner under Namespace, outside any transaction,
// after the Reference histories and before readiness.
type OrganizationDeletionOAuthMigration struct {
	Namespace string
	Source    migrations.Source
	// index is the index the history creates, its readiness guard.
	schema, index string
}

// OrganizationDeletionOAuthMigrationSources returns the concurrent index
// histories organization deletion requires wherever this graph installs
// organization grant storage: the organization API-key exchange schema
// (selected or retained) and the membership session-access schema.
func (s StoreSet) OrganizationDeletionOAuthMigrationSources() ([]OrganizationDeletionOAuthMigration, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.organization == nil || f.organization.deletion == nil {
		return nil, identity.UnavailableError{}
	}
	return f.organization.deletion.oauth.migrations(), nil
}

func (o organizationDeletionOAuth) migrations() []OrganizationDeletionOAuthMigration {
	var out []OrganizationDeletionOAuthMigration
	for _, schema := range o.apiKeyIndexes {
		out = append(out, OrganizationDeletionOAuthMigration{Namespace: OrganizationDeletionOAuthMigrationNamespace + "_api_key_" + schema,
			Source: oauthpg.OrganizationDeletionAPIKeyIndexMigrationSource{Schema: schema, Version: 1}, schema: schema, index: "grants_organization_api_key_owner"})
	}
	for _, schema := range o.membershipIndexes {
		out = append(out, OrganizationDeletionOAuthMigration{Namespace: OrganizationDeletionOAuthMigrationNamespace + "_membership_" + schema,
			Source: oauthpg.OrganizationDeletionMembershipIndexMigrationSource{Schema: schema, Version: 1}, schema: schema, index: "session_access_memberships_organization"})
	}
	return out
}

func (s StoreSet) organizationDeletionOAuthMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	for _, m := range s.state.features.organization.deletion.oauth.migrations() {
		steps, err := m.Source.Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{
			namespace: m.Namespace, history: steps,
			owners: map[migrations.Version]ModuleID{1: "oauth-server/postgres"}, nativeOnly: true, nativeAfterReference: true,
			guards: []migrationGuard{{version: 1, schema: m.schema, tables: []string{m.index}}},
		})
	}
	return catalog, nil
}
