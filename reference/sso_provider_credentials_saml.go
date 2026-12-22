package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

// ComposeStoresWithSAMLSSOProviderCredentials selects original-browser rotation
// of disabled static SAML providers' SP signing credentials. Both credential and
// HTTP selections are required. trustedOrigin is the deployment-owned fixed
// HTTPS SP origin used by native registration, not a browser-supplied value.
// Native local registration and signing validators are selected explicitly.
// This changes no IdP signing pins, provider enablement or default routes and
// performs no provider network I/O. The ordinary and OAuth2 graphs are unchanged.
func ComposeStoresWithSAMLSSOProviderCredentials(c StoreConfiguration, d ReferenceDependencies, trustedOrigin identityhttp.Origin) (StoreSet, error) {
	if c.SSOProviderCredentials == nil || c.HTTPSSOProviderCredentials == nil || !validReferenceSAMLProviderOrigin(trustedOrigin) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_sso_provider_credentials"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{ssoProviderCredentialsSAMLTrustedOrigin: trustedOrigin})
}

func (s *ssoProviderCredentialsState) rotateSAMLProviderCredentials(ctx context.Context, browser ssopg.ProviderCredentialsBrowserConfig, request ssopg.ProviderCredentialsBrowserRequest) (sso.ProviderCredentialsRotateResult, error) {
	native, err := ssopg.NewProviderCredentialsSAMLBrowserService(s.pool, s.provider, ssopg.ProviderCredentialsSAMLBrowserConfig{
		Browser: browser, TrustedOrigin: string(s.samlTrustedOrigin),
		RegistrationValidator: saml.ValidateRegistration, SigningCredentialValidator: saml.ValidateSPSigningCredential,
	})
	if err != nil {
		return sso.ProviderCredentialsRotateResult{}, err
	}
	if s.cutsOver(request.OverlapPolicy) {
		if native, err = native.WithEnabledCredentialCutover(); err != nil {
			return sso.ProviderCredentialsRotateResult{}, err
		}
	}
	return native.ProviderCredentialsRotate(ctx, request)
}
