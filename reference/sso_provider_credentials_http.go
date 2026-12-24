package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-sso"
)

// HTTPSSOProviderCredentialsConfiguration opts into the exact keyed browser
// rotation route. Origins are trusted HTTPS origins. Leave quota fields
// empty to borrow a co-selected canonical administrative rate limiter.
type HTTPSSOProviderCredentialsConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOProviderCredentialsConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderCredentialsConfiguration(redacted)"))
}
func (HTTPSSOProviderCredentialsConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (HTTPSSOProviderCredentialsConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type httpSSOProviderCredentialsState struct {
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *httpSSOProviderCredentialsState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateHTTPSSOProviderCredentialsSelection(c StoreConfiguration) error {
	if h := c.HTTPSSOProviderCredentials; h != nil &&
		(c.SSOProviderCredentials == nil || c.HTTPRate == nil || len(h.Origins) == 0 || len(h.Origins) > 128) {
		return identity.InvalidInputError{Field: "reference_http_sso_provider_credentials"}
	}
	return nil
}

func composeHTTPSSOProviderCredentials(c StoreConfiguration, native *ssoProviderCredentialsState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*httpSSOProviderCredentialsState, error) {
	h := c.HTTPSSOProviderCredentials
	if h == nil {
		return nil, nil
	}
	if err := validateHTTPSSOProviderCredentialsSelection(c); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "reference_http_sso_provider_credentials"}
	if native == nil || rate == nil {
		return nil, invalid
	}
	admin, ownsAdmin, err := selectReferenceAdminRate(organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey,
		Denied: h.Denied, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}, candidates)
	if err != nil {
		return nil, invalid
	}
	return &httpSSOProviderCredentialsState{origins: slices.Clone(h.Origins), admin: admin, ownsAdmin: ownsAdmin}, nil
}

func (s *Server) appendSSOProviderCredentialsFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.httpSSOProviderCredentials == nil {
		return contributions, nil
	}
	native, transport := f.ssoProviderCredentials, f.httpSSOProviderCredentials
	if native == nil || f.session == nil || transport.admin == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_sso_provider_credentials"}
	}
	build := ssohttp.NewProviderCredentialsRotateFeature
	if native.protocol == "oauth2" {
		build = ssohttp.NewProviderCredentialsRotateOAuth2Feature
	} else if native.protocol == "saml" {
		build = ssohttp.NewProviderCredentialsRotateSAMLFeature
	}
	feature, err := build(ssohttp.ProviderCredentialsRotateConfig{
		Network: network, TrustedOrigins: transport.origins, Cookie: f.session.config.Cookie, Sessions: f.session.reader,
		AdminRate: transport.admin, Owner: native, Ingress: native, TrustedOrganizationID: native.scope.OrganizationID,
		EnvelopeKeyID: native.scope.IngressKeyID, Now: time.Now, MaximumDuration: native.provider.MaximumDuration,
		EnabledCutover: native.scope.EnabledCutover,
	})
	if err != nil {
		return nil, err
	}
	guarded, err := s.guardEnterpriseFeatures([]identityhttp.Feature{feature})
	if err != nil {
		return nil, err
	}
	for i, sibling := range contributions {
		if sibling.ID() != feature.ID() {
			continue
		}
		combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: sibling.ID(), Operations: append(sibling.Operations(), guarded[0].Operations()...)})
		if err != nil {
			return nil, err
		}
		contributions[i] = combined
		return contributions, nil
	}
	return append(contributions, guarded[0]), nil
}
