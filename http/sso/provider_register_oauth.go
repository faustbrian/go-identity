package ssohttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const (
	providerRegisterOAuthOperation = "identity.sso.provider.register-oauth"
	providerRegisterOAuthPath      = "/v1/sso/provider/register-oauth"
	providerRegisterOAuthURLBytes  = 2048
)

// ProviderRegisterOAuthRequest carries only the original static registration
// configuration and retry key. Endpoints are not fetched. Domains remain
// pending verification; the request grants no credential or login authority.
// The owner borrows Domains until return and must not mutate it.
type ProviderRegisterOAuthRequest struct {
	AuthorizationEndpoint url.URL
	TokenEndpoint         url.URL
	IdentityEndpoint      url.URL
	RevocationEndpoint    url.URL
	IdentityProofPolicy   sso.IdentityProofPolicy
	Domains               []string
	Mapping               sso.AttributeMapping
	Key                   identity.IdempotencyKey
}

func (ProviderRegisterOAuthRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderRegisterOAuthRequest(redacted)"))
}
func (ProviderRegisterOAuthRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderRegisterOAuthRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderRegisterOAuthOwner authenticates the original browser and checks
// current org:sso-write in its configured organization before native static
// OAuth2 registration, recovery and disclosure. Native ownership supplies the
// command, provider and retry custody; transport quota grants no permission.
// Implementations honor the caller's context and support concurrent calls.
type ProviderRegisterOAuthOwner interface {
	RegisterOAuthProvider(context.Context, ProviderRegisterOIDCBrowser, ProviderRegisterOAuthRequest) (sso.ProviderRegisterOauthResult, error)
}

// ProviderRegisterOAuthAdminRate charges the shared administrative budget for
// the current primary user. It fails closed, with a retry hint only on a
// typed quota denial.
type ProviderRegisterOAuthAdminRate interface {
	Configured() bool
	AdmitProviderRegisterOAuth(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderRegisterOAuthConfig selects static OAuth2 registration for one
// deployment-bound organization. Sessions and Origins guard the original
// cookie and same-origin synchronizer; bearer and Referer fallbacks are not
// accepted. The owners are borrowed and must outlive the handler.
type ProviderRegisterOAuthConfig struct {
	Network               identityhttp.NetworkConfig
	TrustedOrigins        []identityhttp.Origin
	Cookie                session.CookiePolicy
	Sessions              *session.SessionService
	AdminRate             ProviderRegisterOAuthAdminRate
	Owner                 ProviderRegisterOAuthOwner
	TrustedOrganizationID string
	Now                   func() time.Time
	MaximumDuration       time.Duration
}

// NewProviderRegisterOAuthFeature selects only the canonical keyed static
// OAuth2 browser registration operation. It performs no provider I/O and
// does not install credentials, verify domains or enable sign-in.
func NewProviderRegisterOAuthFeature(c ProviderRegisterOAuthConfig) (identityhttp.Feature, error) {
	if !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newProviderRegistrationFeature(providerRegistrationHTTPConfig{
		network: c.Network, origins: c.TrustedOrigins, cookie: c.Cookie, sessions: c.Sessions,
		organization: c.TrustedOrganizationID, now: c.Now, duration: c.MaximumDuration,
	}, providerRegistrationOperation[ProviderRegisterOAuthRequest]{
		id: providerRegisterOAuthOperation, path: providerRegisterOAuthPath, protocol: "oauth2",
		admit: c.AdminRate.AdmitProviderRegisterOAuth, wire: providerRegisterOAuthWire, decode: providerRegisterOAuthDecode,
		register: func(ctx context.Context, browser ProviderRegisterOIDCBrowser, request ProviderRegisterOAuthRequest) (providerRegistrationResult, error) {
			out, err := c.Owner.RegisterOAuthProvider(ctx, browser, request)
			return providerRegistrationResult(out), err
		},
		bindings: func(request ProviderRegisterOAuthRequest) ([]string, sso.AttributeMapping) {
			return request.Domains, request.Mapping
		},
	})
}

func providerRegisterOAuthDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (ProviderRegisterOAuthRequest, error) {
	var request ProviderRegisterOAuthRequest
	invalid := func() (ProviderRegisterOAuthRequest, error) {
		return ProviderRegisterOAuthRequest{}, identityhttp.ErrInvalidInput
	}
	want := 6
	_, hasRevocation := body["revocationEndpoint"]
	if hasRevocation {
		want++
	}
	if len(body) != want || key == (identity.IdempotencyKey{}) {
		return invalid()
	}
	for _, endpoint := range []struct {
		name   string
		target *url.URL
	}{
		{"authorizationEndpoint", &request.AuthorizationEndpoint}, {"tokenEndpoint", &request.TokenEndpoint},
		{"identityEndpoint", &request.IdentityEndpoint}, {"revocationEndpoint", &request.RevocationEndpoint},
	} {
		if endpoint.name == "revocationEndpoint" && !hasRevocation {
			continue
		}
		var wire string
		if !providerUpdateString(body, endpoint.name, &wire, true) || len(wire) > providerRegisterOAuthURLBytes {
			return invalid()
		}
		parsed, err := url.Parse(wire)
		if err != nil || parsed.String() != wire {
			return invalid()
		}
		*endpoint.target = *parsed
	}
	var err error
	request.IdentityProofPolicy, err = providerRegisterOAuthProof(body["identityProofPolicy"])
	if err != nil {
		return invalid()
	}
	request.Domains, request.Mapping, err = providerRegistrationFields(body)
	if err != nil {
		return invalid()
	}
	configuration := sso.ProviderRegisterOauthRequest{
		AuthorizationEndpoint: request.AuthorizationEndpoint, TokenEndpoint: request.TokenEndpoint,
		IdentityEndpoint: request.IdentityEndpoint, RevocationEndpoint: request.RevocationEndpoint,
		IdentityProofPolicy: request.IdentityProofPolicy, Domains: request.Domains, Mapping: request.Mapping,
	}
	if err := configuration.ValidateConfiguration(); err != nil {
		return invalid()
	}
	request.Key = key
	return request, nil
}

func providerRegisterOAuthProof(raw json.RawMessage) (sso.IdentityProofPolicy, error) {
	var body map[string]json.RawMessage
	var spec sso.IdentityProofPolicySpec
	var subject, verification string
	invalid := func() (sso.IdentityProofPolicy, error) {
		return sso.IdentityProofPolicy{}, identityhttp.ErrInvalidInput
	}
	if json.Unmarshal(raw, &body) != nil || len(body) != 4 || json.Unmarshal(body["version"], &spec.Version) != nil ||
		!providerUpdateString(body, "issuer", &spec.Issuer, true) || !providerUpdateString(body, "subjectKind", &subject, true) || !providerUpdateString(body, "emailVerification", &verification, true) {
		return invalid()
	}
	switch subject {
	case "string":
		spec.SubjectKind = sso.OAuthSubjectString
	case "positive-integer":
		spec.SubjectKind = sso.OAuthSubjectPositiveInteger
	default:
		return invalid()
	}
	switch verification {
	case "unverified":
		spec.EmailVerification = sso.OAuthEmailUnverified
	case "boolean-claim":
		spec.EmailVerification = sso.OAuthEmailBooleanClaim
	default:
		return invalid()
	}
	return sso.NewIdentityProofPolicy(spec)
}
