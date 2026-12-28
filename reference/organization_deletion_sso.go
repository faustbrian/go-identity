package reference

import (
	"context"
	"errors"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

// ssoOrganizationDeletionCustody declares the sso custody this graph
// installs, from the same feature predicates its migration catalogs install
// by: enterprise sign-in installs login transactions and the token vault;
// SAML IdP storage, SAML logout and the remote SAML logout start install the
// SAML custody; the OAuth2 grant lifecycle installs fences and receipts; and
// directory sync installs its generations.
func ssoOrganizationDeletionCustody(f *featureState) ssopg.ProviderDeletionSSOCustody {
	signin := f.enterpriseSessionSchema() != ""
	c := ssopg.ProviderDeletionSSOCustody{LoginTransactions: signin, TokenVault: signin, DirectorySync: f.directorySync != nil}
	if saml := f.enterpriseSAML; saml != nil {
		c.SAMLIDPConfirmations = saml.idpStorage
		c.SAMLLogoutSubjects = saml.logout != nil
		remote := saml.logoutStart != nil && saml.logoutStart.remote != nil
		c.SAMLLogoutRequests, c.SAMLLogoutResponses = remote, remote
	}
	if oauth := f.enterpriseOAuth2; oauth != nil {
		c.GrantFences = oauth.grantRefreshHistory || oauth.grantRevocationHistory
		c.GrantRefreshReceipts = oauth.grantRefreshHistory
		c.GrantRevocationReceipts = oauth.grantRevocationHistory
	}
	return c
}

// OrganizationDeletionSSORevocationConfiguration names the service actor
// that revokes a deleted organization's enterprise OAuth2 grants. It revokes
// at exactly the endpoint EnterpriseOAuth2.GrantRevocation configures, for
// the static enterprise OAuth2 profile, so the two can never disagree.
type OrganizationDeletionSSORevocationConfiguration struct {
	ActorID identity.ActorID
}

// ssoOrganizationDeletionRevocationEndpoints derives the revocable providers
// from the composed grant revocation: one, the static profile's provider at
// its configured endpoint.
func ssoOrganizationDeletionRevocationEndpoints(c StoreConfiguration) []ssopg.ProviderGrantRevocationEndpoint {
	if c.EnterpriseOAuth2 == nil || c.EnterpriseOAuth2.GrantRevocation == nil {
		return nil
	}
	p := c.EnterpriseOAuth2.Profile
	return []ssopg.ProviderGrantRevocationEndpoint{{OrganizationID: p.OrganizationID, ProviderID: p.ProviderID, URL: c.EnterpriseOAuth2.GrantRevocation.EndpointURL}}
}

// reconcileSSO settles the composed "sso" consumer of one deletion: it first
// revokes, as the service actor, every OAuth2 grant kept for revocation, each
// once, then settles the organization's sso custody and records the
// acknowledgement in the same transaction. A pending settlement commits its
// erasure and leaves the consumer pending.
func (d *organizationDeletionState) reconcileSSO(ctx context.Context, f FeatureSet, r OrganizationDeletionReconcileRequest, profile identity.LifecycleEventProfileV1, event string, acknowledged func(string) bool) error {
	if !slices.Contains(d.reconciled, "sso") || acknowledged("sso") {
		return nil
	}
	feats := f.state.features
	version := d.keys.SSOEvidenceKeyVersion
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{version: d.keys.SSOEvidenceKey}
	var revocable []ssopg.ProviderGrantRevocationEndpoint
	var revocation *ssopg.SSOOrganizationDeletionRevocation
	if n := d.keys.SSORevocation; n != nil {
		if feats.enterpriseOAuth2 == nil || feats.enterpriseOAuth2.completion == nil {
			return identity.UnavailableError{}
		}
		var err error
		if revocation, err = ssopg.NewSSOOrganizationDeletionRevocation(feats.enterpriseOAuth2.completion,
			ssopg.SSOOrganizationDeletionRevocationConfig{ActorID: n.ActorID, Endpoints: d.ssoRevocationEndpoints}); err != nil {
			return err
		}
		revocable = d.ssoRevocationEndpoints
	}
	session := ""
	if feats.enterpriseSAML != nil && feats.enterpriseSAML.logout != nil {
		session = d.sessionSchema
	}
	consumer, err := ssopg.NewSSOOrganizationDeletion(ssopg.SSOOrganizationDeletionConfig{
		Custody: ssoOrganizationDeletionCustody(feats), ProviderCredentials: true,
		DomainChallenges: feats.ssoDomainVerification != nil, DomainChallengeGenerations: feats.ssoDomainVerification != nil,
		Schema: "sso_providers", SessionSchema: session, RevocableProviders: revocable,
		CurrentKeyVersion: version, RetainedKeys: keys, MaximumDuration: time.Minute,
	})
	if err != nil {
		return err
	}
	scope := ssopg.SSOOrganizationDeletionScope{TenantID: d.tenant, OrganizationID: string(r.OrganizationID),
		CascadeID: identity.CascadeID(r.CascadeID), Generation: r.Generation, EventProfile: profile, EventID: event}
	if revocation != nil {
		grants, err := revocation.RevocableGrants(ctx, scope)
		if err != nil {
			return err
		}
		for _, grant := range grants {
			// A definite refusal leaves this grant for Settle, which erases
			// what can never be revoked; it must not stop the pass. Any other
			// error is retried by the next reconciliation.
			if _, err := revocation.RevokeGrant(ctx, scope, grant); err != nil && !errors.Is(err, sso.ErrForbidden) {
				return err
			}
		}
	}
	return pgx.BeginFunc(ctx, d.pool.Raw(), func(tx pgx.Tx) error {
		got, err := consumer.Settle(ctx, tx, scope)
		if err != nil || len(got.Pending) != 0 {
			return err
		}
		return d.closure.Acknowledge(ctx, tx, d.tenant, r.OrganizationID, got.Acknowledgement)
	})
}

const ssoOrganizationDeletionNamespace = "identity_sso_organization_deletion"

// ssoOrganizationDeletionMigrationCatalog installs what the composed sso
// consumer of organization deletion needs, after the sso histories it
// extends:
//   - the token erasure history, shared with user anonymization;
//   - the organization-deleted erasure reason, with the token vault;
//   - the SAML retirement steps for the composed SAML custody, including
//     the session owner's final-revocation trigger with logout subjects;
//   - the domain challenge capability erasure, with domain verification;
//   - the grant revocation purpose, with the revocation service actor;
//   - its acknowledgement table.
func (s StoreSet) ssoOrganizationDeletionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.organization == nil || f.organization.deletion == nil || !slices.Contains(f.organization.deletion.composed, "sso") {
		return catalog, nil
	}
	custody := ssoOrganizationDeletionCustody(f)
	if custody.TokenVault && !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == userAnonymizationSSOTokenErasureNamespace }) {
		erasure, err := ssoTokenErasureMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, erasure)
	}
	history := migrationHistory{namespace: ssoOrganizationDeletionNamespace, owners: map[migrations.Version]ModuleID{}}
	type step struct {
		on     bool
		owner  ModuleID
		source migrations.Source
		guard  migrationGuard
	}
	session := ""
	if f.enterpriseSAML != nil && f.enterpriseSAML.logout != nil {
		session = f.organization.deletion.sessionSchema
	}
	steps := []step{
		{custody.TokenVault, "sso/postgres", ssopg.SSOOrganizationDeletionTokenErasureMigrationSource{Version: 1, ValidationVersion: 2},
			migrationGuard{version: 1, schema: "sso_providers", constraints: []string{"provider_login_token_sets.provider_login_token_sets_erasure_check"}, constraintValue: "organization-deleted"}},
		{custody.SAMLIDPConfirmations, "sso/postgres", ssopg.SAMLIDPConfirmationRetirementMigrationSource{Version: 3, ValidationVersion: 4},
			migrationGuard{version: 3, schema: "sso_providers", columns: []string{"saml_idp_confirmations.retired_at"}}},
		{custody.SAMLLogoutRequests, "sso/postgres", ssopg.SAMLLogoutRequestRetirementMigrationSource{Version: 5, ValidationVersion: 6},
			migrationGuard{version: 5, schema: "sso_providers", columns: []string{"saml_logout_requests.retired_at"}}},
		{custody.SAMLLogoutSubjects, "sso/postgres", ssopg.SAMLLogoutSubjectRetirementMigrationSource{Version: 7, ValidationVersion: 8},
			migrationGuard{version: 7, schema: "sso_providers", columns: []string{"saml_logout_subjects.retired_at"}}},
		{custody.SAMLLogoutSubjects, "sso/postgres", ssopg.SAMLLogoutSubjectRetirementBasisMigrationSource{Version: 9, ValidationVersion: 10},
			migrationGuard{version: 9, schema: "sso_providers", columns: []string{"saml_logout_subjects.retirement_basis"}}},
		{custody.SAMLLogoutSubjects, "identity/session/postgres", sessionpg.SessionRevocationFinalMigrationSource{Schema: session, Version: 11},
			migrationGuard{version: 11, schema: session, functions: []string{"keep_session_revocation_final"}}},
		{f.ssoDomainVerification != nil, "sso/postgres", ssopg.SSOOrganizationDeletionDomainChallengeMigrationSource{Version: 12, ValidationVersion: 13},
			migrationGuard{version: 12, schema: "sso", columns: []string{"domain_challenge_generation_history.capability_erasure_source"}}},
		{f.organization.deletion.keys.SSORevocation != nil, "sso/postgres", ssopg.SSOOrganizationDeletionGrantRevocationMigrationSource{Version: 14, ValidationVersion: 15},
			migrationGuard{version: 14, schema: "sso_providers", constraints: []string{"provider_grant_fences.provider_grant_fences_attempt_purpose_check"}, constraintValue: "identity.sso.organization-deletion.revoke-grant"}},
		{true, "sso/postgres", ssopg.SSOOrganizationDeletionAcknowledgementMigrationSource{Schema: "sso_providers", Version: 16},
			migrationGuard{version: 16, schema: "sso_providers", tables: []string{"sso_organization_deletion_acknowledgements"}}},
	}
	for _, st := range steps {
		if !st.on {
			continue
		}
		if err := appendEnterpriseMigration(ctx, &history, st.owner, st.source, st.guard); err != nil {
			return nil, err
		}
	}
	return append(catalog, history), nil
}
