package ssohttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

const (
	providerRegisterSAMLOperation = "identity.sso.provider.register-saml"
	providerRegisterSAMLPath      = "/v1/sso/provider/register-saml"
	// These bounds match sso.SAMLConfigurationSpec's public registration profile.
	providerRegisterSAMLCertificateBytes = 64 * 1024
	providerRegisterSAMLCertificates     = 5
	// v1 bounds a submitted IdP metadata document to 1 MiB; the deployment's
	// request body limit may be lower.
	providerRegisterSAMLMetadataBytes = 1 << 20
)

// ProviderRegisterSAMLRequest carries exactly one of explicit IdP configuration
// or a submitted IdP metadata document, and the original retry key, never
// command/provider identity or SP origin. Domains remain pending verification.
// The owner borrows Domains and IDPMetadata until return and must not retain or
// mutate them; Configuration is an immutable native snapshot.
type ProviderRegisterSAMLRequest struct {
	Configuration sso.SAMLConfiguration
	IDPMetadata   []byte
	Domains       []string
	Mapping       sso.AttributeMapping
	Key           identity.IdempotencyKey
}

func (ProviderRegisterSAMLRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderRegisterSAMLRequest(redacted)"))
}
func (ProviderRegisterSAMLRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderRegisterSAMLRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderRegisterSAMLOwner authenticates original cookie and CSRF custody and
// checks current org:sso-write in its fixed trusted organization before native
// registration, recovery and disclosure. The owner validates DER and the SAML
// profile locally; transport shape checks grant no certificate or sign-in trust.
// Native coordination owns command/provider identity and keyed recovery. Calls
// must honor cancellation and support concurrent use without retaining input.
type ProviderRegisterSAMLOwner interface {
	RegisterSAMLProvider(context.Context, ProviderRegisterOIDCBrowser, ProviderRegisterSAMLRequest) (sso.ProviderRegisterSamlResult, error)
}

// ProviderRegisterSAMLAdminRate charges the shared administrative budget for
// the current primary user. It fails closed; only a typed quota denial may
// return a retry hint. Admission supplies no organization permission.
type ProviderRegisterSAMLAdminRate interface {
	Configured() bool
	AdmitProviderRegisterSAML(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderRegisterSAMLConfig opts into explicit SAML browser registration for
// one deployment-bound organization. TrustedOrigin is the native owner's
// canonical HTTPS SP origin, independent of the admin browser's TrustedOrigins;
// neither may be request-selected. Sessions and Origins guard the original
// cookie and synchronizer without bearer or Referer fallback. Dependencies are
// borrowed, concurrency-safe and must outlive the handler.
type ProviderRegisterSAMLConfig struct {
	Network               identityhttp.NetworkConfig
	TrustedOrigins        []identityhttp.Origin
	Cookie                session.CookiePolicy
	Sessions              *session.SessionService
	AdminRate             ProviderRegisterSAMLAdminRate
	Owner                 ProviderRegisterSAMLOwner
	TrustedOrganizationID string
	TrustedOrigin         identityhttp.Origin
	Now                   func() time.Time
	MaximumDuration       time.Duration
}

// NewProviderRegisterSAMLFeature selects only canonical keyed explicit IdP
// registration. It performs no I/O, metadata fetch, signing, enablement or
// callback work. The response describes a disabled provider and unsigned SP
// identity/ACS locations, not published metadata or installed sign-in routes.
func NewProviderRegisterSAMLFeature(c ProviderRegisterSAMLConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) {
		return invalid()
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return invalid()
	}
	// The existing origin validator checks canonical HTTPS independently from
	// browser admission. A separate admin-console origin cannot change SP identity.
	if _, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.TrustedOrigin}, RefererFallback: identityhttp.RefererFallbackDeny}); err != nil {
		return invalid()
	}
	origin := string(c.TrustedOrigin)
	return newProviderRegistrationFeature(providerRegistrationHTTPConfig{
		network: c.Network, origins: c.TrustedOrigins, cookie: c.Cookie, sessions: c.Sessions,
		organization: c.TrustedOrganizationID, now: c.Now, duration: c.MaximumDuration,
	}, providerRegistrationOperation[ProviderRegisterSAMLRequest]{
		id: providerRegisterSAMLOperation, path: providerRegisterSAMLPath, protocol: "saml",
		admit: c.AdminRate.AdmitProviderRegisterSAML, wire: providerRegisterSAMLWire, decode: providerRegisterSAMLDecode,
		register: func(ctx context.Context, browser ProviderRegisterOIDCBrowser, request ProviderRegisterSAMLRequest) (providerRegistrationResult, error) {
			out, err := c.Owner.RegisterSAMLProvider(ctx, browser, request)
			return providerRegistrationResult(out), err
		},
		bindings: func(request ProviderRegisterSAMLRequest) ([]string, sso.AttributeMapping) {
			return request.Domains, request.Mapping
		},
		project: func(response providerRegistrationResponse) (any, error) {
			return providerRegisterSAMLProject(origin, response)
		},
	})
}

func providerRegisterSAMLDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (ProviderRegisterSAMLRequest, error) {
	invalid := func() (ProviderRegisterSAMLRequest, error) {
		return ProviderRegisterSAMLRequest{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 3 || key == (identity.IdempotencyKey{}) {
		return invalid()
	}
	if raw, ok := body["idpMetadata"]; ok {
		var document string
		if _, explicit := body["configuration"]; explicit || json.Unmarshal(raw, &document) != nil || len(document) == 0 ||
			len(document) > providerRegisterSAMLMetadataBytes || !utf8.ValidString(document) {
			return invalid()
		}
		domains, mapping, err := providerRegistrationFields(body)
		if err != nil {
			return invalid()
		}
		return ProviderRegisterSAMLRequest{IDPMetadata: []byte(document), Domains: domains, Mapping: mapping, Key: key}, nil
	}
	var fields map[string]json.RawMessage
	var spec sso.SAMLConfigurationSpec
	if json.Unmarshal(body["configuration"], &fields) != nil || len(fields) != 3 ||
		!providerUpdateString(fields, "entityID", &spec.EntityID, true) || !providerUpdateString(fields, "redirectEndpoint", &spec.RedirectEndpoint, true) {
		return invalid()
	}
	var certificates []json.RawMessage
	if json.Unmarshal(fields["signingCertificates"], &certificates) != nil || len(certificates) < 1 || len(certificates) > providerRegisterSAMLCertificates {
		return invalid()
	}
	for _, raw := range certificates {
		var encoded string
		if json.Unmarshal(raw, &encoded) != nil || len(encoded) == 0 || len(encoded) > base64.StdEncoding.EncodedLen(providerRegisterSAMLCertificateBytes) {
			return invalid()
		}
		der, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(der) == 0 || len(der) > providerRegisterSAMLCertificateBytes || base64.StdEncoding.EncodeToString(der) != encoded {
			return invalid()
		}
		spec.SigningCertificates = append(spec.SigningCertificates, der)
	}
	configuration, err := sso.NewSAMLConfiguration(spec)
	if err != nil {
		return invalid()
	}
	domains, mapping, err := providerRegistrationFields(body)
	if err != nil {
		return invalid()
	}
	return ProviderRegisterSAMLRequest{Configuration: configuration, Domains: domains, Mapping: mapping, Key: key}, nil
}

type providerRegisterSAMLMetadata struct {
	EntityID             string `json:"entityID"`
	AssertionConsumerURL string `json:"assertionConsumerURL"`
}

type providerRegisterSAMLResponse struct {
	providerRegistrationResponse
	SPMetadata providerRegisterSAMLMetadata `json:"spMetadata"`
}

func providerRegisterSAMLProject(origin string, response providerRegistrationResponse) (any, error) {
	path := "/saml2/" + response.ProviderID + "/acs"
	// Native postgres/provider_login_payload.go uses the same public exact-path
	// policy before deriving ACS; an opaque provider ID cannot become URL syntax.
	if _, err := session.NewFrontchannelCookiePolicy(path); err != nil {
		return nil, sso.ErrUnavailable
	}
	return providerRegisterSAMLResponse{providerRegistrationResponse: response, SPMetadata: providerRegisterSAMLMetadata{
		EntityID: origin + "/saml2/" + response.ProviderID + "/metadata", AssertionConsumerURL: origin + path,
	}}, nil
}
