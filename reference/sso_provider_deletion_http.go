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

// HTTPSSOProviderDeletionConfiguration opts into browser deletion admission.
// The route returns the pending cascade, not cleanup completion. Leave quota
// fields empty to borrow a co-selected administrative limiter.
type HTTPSSOProviderDeletionConfiguration struct {
	Origins        []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPSSOProviderDeletionConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPSSOProviderDeletionConfiguration(redacted)"))
}

func (HTTPSSOProviderDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (HTTPSSOProviderDeletionConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

type httpSSOProviderDeletionState struct {
	origins   []identityhttp.Origin
	admin     *organizationhttp.AdminRateLimiter
	ownsAdmin bool
}

func (s *httpSSOProviderDeletionState) close() {
	if s != nil && s.ownsAdmin {
		_ = s.admin.Close()
	}
}

func validateHTTPSSOProviderDeletionSelection(c StoreConfiguration) error {
	if h := c.HTTPSSOProviderDeletion; h != nil &&
		(c.SSOProviderDeletion == nil || c.HTTPRate == nil || len(h.Origins) == 0 || len(h.Origins) > 128) {
		return identity.InvalidInputError{Field: "reference_http_sso_provider_deletion"}
	}
	return nil
}

func composeHTTPSSOProviderDeletion(c StoreConfiguration, native *ssoProviderDeletionState, rate *httpRateState, candidates []*organizationhttp.AdminRateLimiter) (*httpSSOProviderDeletionState, error) {
	h := c.HTTPSSOProviderDeletion
	if h == nil {
		return nil, nil
	}
	if err := validateHTTPSSOProviderDeletionSelection(c); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "reference_http_sso_provider_deletion"}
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
	return &httpSSOProviderDeletionState{origins: slices.Clone(h.Origins), admin: admin, ownsAdmin: ownsAdmin}, nil
}

func (s *Server) appendSSOProviderDeletionFeature(contributions []identityhttp.Feature, network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.httpSSOProviderDeletion == nil {
		return contributions, nil
	}
	native, transport := f.ssoProviderDeletion, f.httpSSOProviderDeletion
	if native == nil || f.session == nil || transport.admin == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_sso_provider_deletion"}
	}
	feature, err := ssohttp.NewProviderDeleteFeature(ssohttp.ProviderDeleteConfig{
		Network: network, TrustedOrigins: transport.origins, Cookie: f.session.config.Cookie, Sessions: f.session.reader,
		AdminRate: transport.admin, Owner: native, Now: time.Now, MaximumDuration: native.provider.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	return s.appendSSOProviderRegistrationContribution(contributions, feature)
}
