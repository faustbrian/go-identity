package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// #nosec G101 -- API route path, not a credential.
const providerCredentialsRotatePath = "/v1/sso/provider/credentials-rotate"

// ProviderCredentialsRotateBrowser preserves original mapped cookie and
// synchronizer custody. It is not authentication or fresh credentials authority.
type ProviderCredentialsRotateBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (ProviderCredentialsRotateBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderCredentialsRotateBrowser(redacted)"))
}
func (ProviderCredentialsRotateBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderCredentialsRotateBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderCredentialsRotateOwner invokes the organization-bound native
// selected disabled-static-provider transition, retaining the original key/intent
// and server-owned command identity. It reauthenticates current cookie/CSRF and
// encrypted reference, fresh org:sso-credentials and current primary authority
// at write/recovery and disclosure. Transport admission grants none of these.
// Calls must honor ctx and support concurrency.
type ProviderCredentialsRotateOwner interface {
	RotateProviderCredentials(context.Context, ProviderCredentialsRotateBrowser, ProviderCredentialsRotateRequest) (sso.ProviderCredentialsRotateResult, error)
}

// ProviderCredentialsRotateAdminRate enters the shared canonical rate.admin
// budget with the current primary-session user. It fails closed when unavailable;
// Retry-After is meaningful only with ErrRateLimited. Calls honor cancellation.
type ProviderCredentialsRotateAdminRate interface {
	Configured() bool
	AdmitProviderCredentialsRotate(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderCredentialsRotateConfig configures the explicitly selected disabled
// static provider profile. Organization and envelope key must equal the bound
// native owner's trusted profile. Sessions read current primary authority.
// Origins are exact HTTPS origins; bearer and Referer fallbacks are forbidden. All dependencies
// remain caller-owned, live and concurrency-safe for the handler's lifetime.
// Construction performs no ingress, native mutation or provider network I/O.
type ProviderCredentialsRotateConfig struct {
	Network               identityhttp.NetworkConfig
	TrustedOrigins        []identityhttp.Origin
	Cookie                session.CookiePolicy
	Sessions              *session.SessionService
	AdminRate             ProviderCredentialsRotateAdminRate
	Owner                 ProviderCredentialsRotateOwner
	Ingress               ProviderCredentialsRotateIngress
	TrustedOrganizationID string
	EnvelopeKeyID         string
	Now                   func() time.Time
	MaximumDuration       time.Duration
	// EnabledCutover additionally accepts overlap mode "enabled-immediate" for
	// an already-enabled static OIDC provider. The bound owner must select the
	// native enabled cutover; zero keeps the disabled-only "none" profile.
	EnabledCutover bool
}

type providerCredentialsRotateHTTP struct {
	config   ProviderCredentialsRotateConfig
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	protocol string
}
type providerCredentialsRotateHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderCredentialsRotateBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	body       map[string]json.RawMessage
	key        identity.IdempotencyKey
}

// NewProviderCredentialsRotateFeature opts into exactly the canonical keyed
// stored-browser credentials operation for disabled static OIDC. It mounts no
// provider update, enablement, discovery, OAuth2 or SAML operation. The default
// legacy rotate profile remains unchanged and is not selected by this factory.
func NewProviderCredentialsRotateFeature(c ProviderCredentialsRotateConfig) (identityhttp.Feature, error) {
	return newProviderCredentialsRotateFeature(c, "oidc")
}

func providerCredentialsRotationProtocol(protocol string) bool {
	return protocol == "oidc" || protocol == "oauth2" || protocol == "saml"
}

func newProviderCredentialsRotateFeature(c ProviderCredentialsRotateConfig, protocol string) (identityhttp.Feature, error) {
	handler, err := newProviderCredentialsRotateHTTPForProtocol(c, protocol)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "sso", OperationID: providerCredentialsRotateOperation, Handler: handler,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = providerCredentialsRotateWire(cookie.Name, protocol, c.EnabledCutover)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

func newProviderCredentialsRotateHTTP(c ProviderCredentialsRotateConfig) (http.Handler, error) {
	return newProviderCredentialsRotateHTTPForProtocol(c, "oidc")
}

func newProviderCredentialsRotateHTTPForProtocol(c ProviderCredentialsRotateConfig, protocol string) (http.Handler, error) {
	if !providerCredentialsRotationProtocol(protocol) || c.EnabledCutover && protocol != "oidc" || !c.Sessions.Configured() || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) || !configuredOwner(c.Ingress) || !validProviderID(c.TrustedOrganizationID) || !validProviderID(c.EnvelopeKeyID) || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h := providerCredentialsRotateHTTP{config: c, network: network, decoder: decoder, csrf: csrf, cookie: cookie.Name, protocol: protocol}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerCredentialsRotateHTTPState]{
		MaximumDuration: c.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s providerCredentialsRotateHTTPState) (providerCredentialsRotateHTTPState, error) {
			read, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(c.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerCredentialsRotateHTTPState) error {
			retry, err := c.AdminRate.AdmitProviderCredentialsRotate(r.Context(), s.facts, providerCredentialsRotateOperation, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return discoveryRateDenial{retry: retry}
			}
			if err != nil || s.read.ValidateAt(c.Now()) != nil {
				return sso.ErrUnavailable
			}
			return nil
		}, Handle: h.execute,
	})
}

func (h providerCredentialsRotateHTTP) decode(r *http.Request) (providerCredentialsRotateHTTPState, error) {
	var s providerCredentialsRotateHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != providerCredentialsRotatePath || r.URL.EscapedPath() != providerCredentialsRotatePath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !discoveryHeadersAllowed(r, facts) {
		return s, sso.ErrForbidden
	}
	if _, _, err = h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.key, _, err = h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	cookie, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return s, sso.ErrForbidden
	}
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.facts = facts
	s.browser = ProviderCredentialsRotateBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.body, err = identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	return s, nil
}

func (h providerCredentialsRotateHTTP) execute(w http.ResponseWriter, r *http.Request, s providerCredentialsRotateHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	request, err := providerCredentialsRotateDecodeSelected(r.Context(), s.body, s.key, s.browser.TenantID, h.config.TrustedOrganizationID, h.config.EnvelopeKeyID, h.protocol, h.config.EnabledCutover, h.config.Ingress)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.RotateProviderCredentials(r.Context(), s.browser, request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !providerCredentialsRotateResultValid(s, request, out) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, providerCredentialsRotateResponse{out.ProviderID, out.Version, out.Active, out.ReconciliationRequired, directoryCompletion{out.Completion.Binding.CommandID, "committed"}})
}

func providerCredentialsRotateResultValid(s providerCredentialsRotateHTTPState, request ProviderCredentialsRotateRequest, out sso.ProviderCredentialsRotateResult) bool {
	receipt := out.Completion
	if out.ProviderID != request.ProviderID || out.Version != request.ExpectedVersion+1 || !out.Active || out.ReconciliationRequired || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return false
	}
	b, feature := receipt.Binding, receipt.Feature
	return feature.Operation.Owner == "sso" && b.OperationID == providerCredentialsRotateOperation && b.ActorKind == authorization.SubjectUser && b.TenantID == s.browser.TenantID && b.UserID == s.user && b.ActorID == identity.ActorID(s.user) && b.RecordID == out.ProviderID && feature.BeforeVersion == request.ExpectedVersion && feature.AfterVersion == out.Version
}

type providerCredentialsRotateResponse struct {
	ProviderID             string              `json:"providerID"`
	Version                uint64              `json:"version"`
	Active                 bool                `json:"active"`
	ReconciliationRequired bool                `json:"reconciliationRequired"`
	Completion             directoryCompletion `json:"completion"`
}
