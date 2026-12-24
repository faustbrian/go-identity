package reference

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

const ssoProviderRegisterSAMLField = "reference_sso_provider_register_saml"

// SSOProviderRegisterSAMLConfiguration selects disabled static SAML
// registration for one deployment-bound tenant and organization. The trusted
// SP origin is fixed across reconstructed browser graphs.
type SSOProviderRegisterSAMLConfiguration struct {
	TenantID               identity.TenantID
	OrganizationID         string
	PolicyID, KeyReference string
	Authorization          ssopg.ProviderRegistrationAuthorization
	TrustedOrigin          identityhttp.Origin
	// Hooks optionally runs application hooks on this provider operation
	// (ssopg.ProviderServiceConfig.Hooks).
	Hooks *ssopg.ProviderHooks
}

func (c *SSOProviderRegisterSAMLConfiguration) registrationSelection() *SSOProviderRegisterOIDCConfiguration {
	if c == nil {
		return nil
	}
	return &SSOProviderRegisterOIDCConfiguration{
		TenantID: c.TenantID, OrganizationID: c.OrganizationID,
		PolicyID: c.PolicyID, KeyReference: c.KeyReference, Authorization: c.Authorization, Hooks: c.Hooks,
	}
}

// HTTPSSOProviderRegisterSAMLConfiguration independently exposes the browser
// route. Origins is the browser allowlist, not the SP identity. Empty quota
// fields reuse an explicitly configured shared administrative limiter.
type HTTPSSOProviderRegisterSAMLConfiguration HTTPSSOProviderRegisterOIDCConfiguration

func (HTTPSSOProviderRegisterSAMLConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderRegisterSAMLConfiguration(redacted)"))
}

func (HTTPSSOProviderRegisterSAMLConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (HTTPSSOProviderRegisterSAMLConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type ssoProviderRegisterSAMLState struct {
	*ssoProviderRegisterOIDCState
	spOrigin identityhttp.Origin
}

func (s *ssoProviderRegisterSAMLState) close() {
	if s != nil {
		s.ssoProviderRegisterOIDCState.close()
	}
}

func validateSSOProviderRegisterSAMLSelection(c StoreConfiguration) error {
	native := c.SSOProviderRegisterSAML
	if err := validateSSOProviderRegistrationSelection(c, native.registrationSelection(),
		(*HTTPSSOProviderRegisterOIDCConfiguration)(c.HTTPSSOProviderRegisterSAML), ssoProviderRegisterSAMLField); err != nil {
		return err
	}
	if native == nil {
		return nil
	}
	if !validReferenceSAMLProviderOrigin(native.TrustedOrigin) {
		return identity.InvalidInputError{Field: ssoProviderRegisterSAMLField}
	}
	return nil
}

func validReferenceSAMLProviderOrigin(trusted identityhttp.Origin) bool {
	origin := string(trusted)
	u, err := url.Parse(origin)
	return err == nil && len(origin) <= 512 && !strings.ContainsAny(origin, "\\#%") && u.Scheme == "https" && u.Hostname() != "" &&
		u.Host == strings.ToLower(u.Host) && u.User == nil && u.Opaque == "" && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.String() == origin
}

func composeSSOProviderRegisterSAML(c StoreConfiguration, d ReferenceDependencies, crypto *envelope.Service, sessions *sessionState, org *organizationState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*ssoProviderRegisterSAMLState, error) {
	if err := validateSSOProviderRegisterSAMLSelection(c); err != nil {
		return nil, err
	}
	native := c.SSOProviderRegisterSAML
	if native == nil {
		return nil, nil
	}
	common, err := composeSSOProviderRegistration(c, d, crypto, sessions, org, rate, candidates,
		native.registrationSelection(), (*HTTPSSOProviderRegisterOIDCConfiguration)(c.HTTPSSOProviderRegisterSAML), ssoProviderRegisterSAMLField)
	if err != nil {
		return nil, err
	}
	return &ssoProviderRegisterSAMLState{ssoProviderRegisterOIDCState: common, spOrigin: native.TrustedOrigin}, nil
}

func (s *ssoProviderRegisterSAMLState) RegisterSAMLProvider(ctx context.Context, b ssohttp.ProviderRegisterOIDCBrowser, r ssohttp.ProviderRegisterSAMLRequest) (sso.ProviderRegisterSamlResult, error) {
	browser, err := s.registrationBrowser(b)
	if err != nil {
		return sso.ProviderRegisterSamlResult{}, err
	}
	native, err := ssopg.NewProviderSAMLRegistrationBrowserService(s.pool, s.provider, browser, string(s.spOrigin), saml.ValidateRegistration)
	if err != nil {
		return sso.ProviderRegisterSamlResult{}, err
	}
	return native.ProviderRegisterSaml(ctx, ssopg.ProviderSAMLRegistrationBrowserRequest{
		Configuration: r.Configuration, IDPMetadata: r.IDPMetadata, Domains: r.Domains, Mapping: r.Mapping, Key: r.Key,
	})
}

func (s *Server) appendSSOProviderRegisterSAMLFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.ssoProviderRegisterSAML == nil || f.ssoProviderRegisterSAML.admin == nil {
		return contributions, nil
	}
	native := f.ssoProviderRegisterSAML
	feature, err := ssohttp.NewProviderRegisterSAMLFeature(ssohttp.ProviderRegisterSAMLConfig{
		Network: network, TrustedOrigins: native.origins, TrustedOrganizationID: native.scope.OrganizationID,
		TrustedOrigin: native.spOrigin, Cookie: f.session.config.Cookie, Sessions: f.session.reader,
		Owner: native, AdminRate: native.admin, Now: time.Now, MaximumDuration: native.provider.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	return s.appendSSOProviderRegistrationContribution(contributions, feature)
}

var _ ssohttp.ProviderRegisterSAMLOwner = (*ssoProviderRegisterSAMLState)(nil)
var _ ssohttp.ProviderRegisterSAMLAdminRate = (*organizationhttp.AdminRateLimiter)(nil)
