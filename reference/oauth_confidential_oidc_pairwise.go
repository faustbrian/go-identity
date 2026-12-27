package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type oauthConfidentialOIDCPairwiseState struct {
	policy       *oidc.SubjectPolicy
	registration oauth.OIDCSubjectKeyRegistration
	store        *oauthpg.Store
}

// ComposeStoresWithOAuthConfidentialOIDCPairwise selects an issuer with
// managed confidential Basic openid-only pairwise clients. The subject
// policy must match all trusted pairwise registrations and use the existing
// Reference keyring. It is authenticated and copied during construction.
// Apply the selected history and install and activate the configured
// subject key before issuing pairwise identities. HTTP remains opt-in.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCPairwise(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_pairwise"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPairwise: &policy})
}

func composeOAuthConfidentialOIDCPairwise(c oidc.SubjectPolicyConfig, protocol oauth.Config, keys *keyring.Provider, public bool) (*oauthConfidentialOIDCPairwiseState, error) {
	invalid := identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_pairwise"}
	if c.Issuer != protocol.Issuer || c.Environment != protocol.Environment {
		return nil, invalid
	}
	registrations := protocol.ManagedClients.PairwiseRegistrations
	if public {
		registrations = protocol.ManagedClients.PublicPairwiseRegistrations
	}
	for _, registered := range registrations {
		if registered.PolicyID() != c.PolicyID || registered.PolicyVersion() != c.PolicyVersion {
			return nil, invalid
		}
	}
	cipher, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	policy, err := oidc.NewSubjectPolicy(context.Background(), c, cipher)
	if err != nil {
		return nil, invalid
	}
	registration, err := policy.KeyRegistration(c.ActiveKeyVersion)
	if err != nil {
		return nil, invalid
	}
	return &oauthConfidentialOIDCPairwiseState{policy: policy, registration: registration}, nil
}

// InstallPairwiseSubjectKey stages the configured exact encrypted subject
// key with the native issuer. This in-process operator action does not
// activate the key or expose an HTTP endpoint.
func (a OAuthConfidentialOIDCAdministration) InstallPairwiseSubjectKey(ctx context.Context) error {
	return a.withPairwiseSubject(ctx, func(work context.Context, selected *oauthConfidentialOIDCPairwiseState) error {
		return selected.store.InstallSubjectKey(work, selected.registration)
	})
}

// ActivatePairwiseSubjectKey activates the configured staged subject-key
// version through the native issuer, without changing any existing subjects.
func (a OAuthConfidentialOIDCAdministration) ActivatePairwiseSubjectKey(ctx context.Context) error {
	return a.withPairwiseSubject(ctx, func(work context.Context, selected *oauthConfidentialOIDCPairwiseState) error {
		registration := selected.registration
		return selected.store.ActivateSubjectKey(work, registration.PolicyID, registration.PolicyVersion, registration.KeyVersion)
	})
}

func (a OAuthConfidentialOIDCAdministration) withPairwiseSubject(ctx context.Context, use func(context.Context, *oauthConfidentialOIDCPairwiseState) error) error {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	selected := a.state.features.oauthConfidentialOIDC
	if selected == nil || selected.pairwise == nil {
		return identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_pairwise"}
	}
	return use(work, selected.pairwise)
}
