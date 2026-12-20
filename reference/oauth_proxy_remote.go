package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// OAuthProxyInitiationPath is the separately selected production control POST.
// It is not a browser navigation or the provider's registered callback.
const OAuthProxyInitiationPath = "/oauth2/proxy/start"
const proxyInitiationWireLimit = 16384

// HTTPOAuthProxyInitiationConfiguration enables server-to-server initiation for
// the production owner's single configured preview application. Endpoint must
// be its canonical HTTPS origin plus OAuthProxyInitiationPath. Mount the
// owner's separate InitiationHandler; browser origins and cookies are denied.
type HTTPOAuthProxyInitiationConfiguration struct{ Endpoint string }

// OAuthProxyRemoteConfiguration freezes one enrolled production application.
// Endpoint and the provider callback must share an exact canonical HTTPS origin.
// HTTPClient is borrowed only at construction: its value is copied, redirects
// and cookie jars are disabled. Its transport must authenticate TLS normally,
// honor context cancellation and support concurrent calls. No retry is made.
// Clock and the transport are borrowed for the owner's lifetime.
type OAuthProxyRemoteConfiguration struct {
	// ProductionGlobalAuthority selects the globally bound production profile.
	// Empty accepts the legacy profile only. The preview separately checks this
	// exact authority against its configured production-primary reader.
	ProductionGlobalAuthority string
	Endpoint                  string
	TenantID                  identity.TenantID
	ProductionDeployment      string
	Target                    oauthproxy.PreviewTarget
	Provider                  oauth.ProviderProfile
	ClaimsProfile             string
	ClaimsVersion             uint64
	Clock                     oauth.Clock
	MaximumDuration           time.Duration
	HTTPClient                *http.Client
}

// OAuthProxyRemote is one immutable server-to-server initiation peer. It owns
// no goroutine, pool, browser state or transport cleanup. Zero is invalid.
type OAuthProxyRemote struct {
	config OAuthProxyRemoteConfiguration
	client http.Client
}

// NewOAuthProxyRemote validates the fixed application without network I/O.
func NewOAuthProxyRemote(c OAuthProxyRemoteConfiguration) (*OAuthProxyRemote, error) {
	endpoint, err := proxyInitiationEndpoint(c.Endpoint)
	if err != nil || c.HTTPClient == nil || nilServerDependency(c.Clock) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 20*time.Second ||
		c.Provider.GoogleAccounts || c.Provider.ValidateQueryCallback() != nil ||
		c.Provider.RedirectURI != endpoint.Scheme+"://"+endpoint.Host+oauthhttp.ProxyForwardPath ||
		!remoteProxyName(c.ProductionDeployment) || !remoteProxyName(c.Target.Deployment) || c.ProductionDeployment == c.Target.Deployment ||
		!remoteProxyName(c.Target.Recipient) || !remoteProxyName(c.ClaimsProfile) || c.ClaimsVersion == 0 {
		return nil, oauthproxy.InitiationInvalid
	}
	if c.ProductionGlobalAuthority != "" && (kernel.DirectoryAuthorityQuery{TenantID: c.TenantID, GlobalAuthorityID: c.ProductionGlobalAuthority}).Validate() != nil {
		return nil, oauthproxy.InitiationInvalid
	}
	if _, err := identity.ParseIdentifierID(string(c.TenantID)); err != nil {
		return nil, oauthproxy.InitiationInvalid
	}
	// Reuse the shipped preview endpoint validator rather than accepting a new
	// URL dialect. The same-origin root is validation-only, never mounted.
	target, err := url.Parse(c.Target.Redirect)
	if err != nil || c.Target.Origin != target.Scheme+"://"+target.Host {
		return nil, oauthproxy.InitiationInvalid
	}
	if _, err := oauthhttp.NewProxyHandoffLanding(c.Target.Redirect, c.Target.Origin+"/"); err != nil {
		return nil, oauthproxy.InitiationInvalid
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	client := *c.HTTPClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &OAuthProxyRemote{config: c, client: client}, nil
}

type proxyInitiationRequest struct {
	Version            uint8
	CommandID          identity.CommandID
	TransactionID      identity.PreAuthTransactionID
	RequestFingerprint [32]byte
	Remember           session.RememberPolicySpec
}

// A named projection intentionally has no native binding serialization method.
// Remember overrides the embedded policy with its explicit scalar projection.
// This wire is private to the authenticated control protocol, never generic
// native-object serialization or provider-token relay.
type proxyInitiationBinding oauth.ProxyOIDCEvidenceBinding
type proxyInitiationResponse struct {
	Version                 uint8
	State, Nonce, Challenge string
	proxyInitiationBinding
	Remember session.RememberPolicySpec
}

// InitiationHandler returns the explicitly selected control handler, or 404
// when unselected. It exposes no browser, provider callback or session route.
func (p *OAuthProxyProduction) InitiationHandler() http.Handler {
	if p == nil || p.initiationHandler == nil {
		return http.NotFoundHandler()
	}
	return p.initiationHandler
}

func (p *OAuthProxyProduction) newInitiationHandler(raw string, duration time.Duration) (http.Handler, error) {
	endpoint, err := proxyInitiationEndpoint(raw)
	if err != nil || p.provider.RedirectURI != endpoint.Scheme+"://"+endpoint.Host+oauthhttp.ProxyForwardPath {
		return nil, oauthproxy.InitiationInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyInitiationHeaders(w)
		if !proxyInitiationTrustedRequest(r, endpoint) {
			proxyInitiationReject(w, oauthproxy.InitiationDenied)
			return
		}
		credential := r.Header.Get("Authorization")
		if !strings.HasPrefix(credential, "Bearer ") || len(credential) <= 7 || len(credential) > 8192+7 || strings.ContainsAny(credential[7:], " \t\r\n") {
			proxyInitiationReject(w, oauthproxy.InitiationDenied)
			return
		}
		var input proxyInitiationRequest
		if err := decodeProxyInitiation(r.Body, &input); err != nil || input.Version != proxyInitiationVersion(p.globalAuthority) {
			proxyInitiationReject(w, oauthproxy.InitiationInvalid)
			return
		}
		remember, err := session.NewRememberPolicy(input.Remember)
		if err != nil {
			proxyInitiationReject(w, oauthproxy.InitiationInvalid)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), duration)
		defer cancel()
		result, err := p.Start(ctx, oauthproxy.InitiationRequest{
			Credential: authentication.NewBearerCredential(credential[7:]), CommandID: input.CommandID,
			TransactionID: input.TransactionID, RequestFingerprint: input.RequestFingerprint, Remember: remember,
		})
		if err != nil {
			proxyInitiationReject(w, err)
			return
		}
		binding, bound := result.Binding()
		authorization, issued := result.Authorization()
		if !bound || !issued || ctx.Err() != nil {
			proxyInitiationReject(w, oauthproxy.InitiationUnavailable)
			return
		}
		parsed, err := url.Parse(authorization.URL())
		if err != nil {
			proxyInitiationReject(w, oauthproxy.InitiationUnavailable)
			return
		}
		query := parsed.Query()
		projection := proxyInitiationBinding(binding)
		wire, err := json.Marshal(proxyInitiationResponse{Version: input.Version, State: query.Get("state"), Nonce: query.Get("nonce"), Challenge: query.Get("code_challenge"), proxyInitiationBinding: projection, Remember: input.Remember})
		defer clear(wire)
		if err != nil || len(wire) > proxyInitiationWireLimit || ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) {
			proxyInitiationReject(w, oauthproxy.InitiationUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(wire)
	}), nil
}

// Start authenticates the fixed deployment and returns its fresh native result.
// The result is not browser authority: trusted composition MUST persist the
// original preview binding before disclosing the authorization URL. Prefer
// FeatureSet.StartOAuthProxyPreviewRemote for that full composition. Any network
// error or non-success withholds both outputs and is never automatically retried.
func (p *OAuthProxyRemote) Start(ctx context.Context, request oauthproxy.InitiationRequest) (oauth.AuthorizationRequest, oauth.ProxyOIDCEvidenceBinding, error) {
	var empty oauth.AuthorizationRequest
	var noBinding oauth.ProxyOIDCEvidenceBinding
	if p == nil || p.config.Endpoint == "" || ctx == nil || ctx.Err() != nil {
		return empty, noBinding, oauthproxy.InitiationInvalid
	}
	remember, err := request.Remember.Bindings()
	if err != nil || request.Credential.Token() == "" || len(request.Credential.Token()) > 8192 || strings.ContainsAny(request.Credential.Token(), " \t\r\n") {
		return empty, noBinding, oauthproxy.InitiationInvalid
	}
	if _, err := identity.ParseCommandID(string(request.CommandID)); err != nil {
		return empty, noBinding, oauthproxy.InitiationInvalid
	}
	if _, err := identity.ParsePreAuthTransactionID(string(request.TransactionID)); err != nil || string(request.CommandID) == string(request.TransactionID) || request.RequestFingerprint == ([32]byte{}) {
		return empty, noBinding, oauthproxy.InitiationInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	body, err := json.Marshal(proxyInitiationRequest{proxyInitiationVersion(p.config.ProductionGlobalAuthority), request.CommandID, request.TransactionID, request.RequestFingerprint, remember})
	defer clear(body)
	if err != nil {
		return empty, noBinding, oauthproxy.InitiationInvalid
	}
	outgoing, err := http.NewRequestWithContext(ctx, http.MethodPost, p.config.Endpoint, bytes.NewReader(body))
	if err != nil {
		return empty, noBinding, oauthproxy.InitiationInvalid
	}
	outgoing.Header.Set("Content-Type", "application/json")
	outgoing.Header.Set("Authorization", "Bearer "+request.Credential.Token())
	response, err := p.client.Do(outgoing)
	if err != nil {
		return empty, noBinding, oauthproxy.InitiationUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusForbidden {
			return empty, noBinding, oauthproxy.InitiationDenied
		}
		return empty, noBinding, oauthproxy.InitiationUnavailable
	}
	var output proxyInitiationResponse
	if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 || decodeProxyInitiation(response.Body, &output) != nil || output.Version != proxyInitiationVersion(p.config.ProductionGlobalAuthority) {
		return empty, noBinding, oauthproxy.InitiationUnavailable
	}
	binding := oauth.ProxyOIDCEvidenceBinding(output.proxyInitiationBinding)
	binding.Remember, err = session.NewRememberPolicy(output.Remember)
	if err != nil || binding.Remember != request.Remember || !p.matches(binding, request, output) {
		return empty, noBinding, oauthproxy.InitiationDenied
	}
	authorization, err := oauth.OIDCAuthorization(ctx, p.config.Provider, oauth.AuthorizationParameters{State: output.State, Nonce: output.Nonce, PKCEChallenge: output.Challenge})
	if err != nil || ctx.Err() != nil {
		return empty, noBinding, oauthproxy.InitiationUnavailable
	}
	return authorization, binding, nil
}

func proxyInitiationVersion(authority string) uint8 {
	if authority != "" {
		return 2
	}
	return 1
}

func (p *OAuthProxyRemote) matches(b oauth.ProxyOIDCEvidenceBinding, r oauthproxy.InitiationRequest, wire proxyInitiationResponse) bool {
	c, now := p.config, p.config.Clock.Now()
	if b.ProductionGlobalAuthority != c.ProductionGlobalAuthority ||
		(c.ProductionGlobalAuthority == "") != (b.ProductionGlobalVersion == 0) {
		return false
	}
	return b.TenantID == c.TenantID && b.CommandID == r.CommandID && b.TransactionID == r.TransactionID && b.RequestFingerprint == r.RequestFingerprint &&
		b.ProductionDeployment == c.ProductionDeployment && b.PreviewDeployment == c.Target.Deployment && b.PreviewOrigin == c.Target.Origin && b.PreviewRedirect == c.Target.Redirect && b.Recipient == c.Target.Recipient &&
		b.ProviderID == c.Provider.ID && b.ProviderVersion == c.Provider.Version && b.Issuer == c.Provider.Issuer && b.ClientID == c.Provider.ClientID &&
		b.ClaimsProfile == c.ClaimsProfile && b.ClaimsVersion == c.ClaimsVersion && b.StateDigest == sha256.Sum256([]byte(wire.State)) && b.PKCEChallengeDigest == sha256.Sum256([]byte(wire.Challenge)) &&
		!now.IsZero() && !b.IssuedAt.IsZero() && !b.IssuedAt.After(now) && now.Before(b.ExpiresAt) && b.ExpiresAt.Sub(b.IssuedAt) > 0 && b.ExpiresAt.Sub(b.IssuedAt) <= 5*time.Minute
}

func proxyInitiationEndpoint(raw string) (*url.URL, error) {
	endpoint, err := url.Parse(raw)
	if err != nil || endpoint.Path != OAuthProxyInitiationPath {
		return nil, oauthproxy.InitiationInvalid
	}
	origin := endpoint.Scheme + "://" + endpoint.Host
	if _, err := oauthhttp.NewProxyHandoffLanding(raw, origin+"/"); err != nil {
		return nil, oauthproxy.InitiationInvalid
	}
	return endpoint, nil
}

func proxyInitiationTrustedRequest(r *http.Request, endpoint *url.URL) bool {
	if r == nil || r.URL == nil || r.TLS == nil || r.Host != endpoint.Host || r.Method != http.MethodPost || r.URL.Path != endpoint.Path || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.User != nil || r.URL.Opaque != "" ||
		r.URL.Scheme != "" && r.URL.Scheme != "https" || r.URL.Host != "" && r.URL.Host != endpoint.Host ||
		r.ContentLength <= 0 || r.ContentLength > proxyInitiationWireLimit || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Header.Get("Content-Type") != "application/json" {
		return false
	}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if lower == "cookie" || lower == "origin" || lower == "referer" || strings.HasPrefix(lower, "sec-fetch-") {
			return false
		}
		if lower == "authorization" && (name != "Authorization" || len(values) != 1) {
			return false
		}
	}
	return len(r.Header.Values("Authorization")) == 1
}

func decodeProxyInitiation(reader io.Reader, target any) error {
	if reader == nil {
		return oauthproxy.InitiationInvalid
	}
	wire, err := io.ReadAll(io.LimitReader(reader, proxyInitiationWireLimit+1))
	defer clear(wire)
	if err != nil || len(wire) == 0 || len(wire) > proxyInitiationWireLimit {
		return oauthproxy.InitiationInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return oauthproxy.InitiationInvalid
	}
	// Canonical encoding also rejects duplicate names, case aliases and trailing
	// JSON before native initiation consumes a command or releases a result.
	canonical, err := json.Marshal(target)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return oauthproxy.InitiationInvalid
	}
	return nil
}

func remoteProxyName(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, b := range []byte(value) {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return true
}
func proxyInitiationHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Del("Set-Cookie")
	w.Header().Del("Location")
}
func proxyInitiationReject(w http.ResponseWriter, err error) {
	status, body := http.StatusServiceUnavailable, `{"error":"unavailable"}`
	if errors.Is(err, oauthproxy.InitiationDenied) {
		status, body = http.StatusForbidden, `{"error":"denied"}`
	}
	if errors.Is(err, oauthproxy.InitiationInvalid) {
		status, body = http.StatusBadRequest, `{"error":"invalid_request"}`
	}
	proxyInitiationHeaders(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
func (*OAuthProxyRemote) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OAuthProxyRemote(redacted)")
}
func (OAuthProxyRemoteConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OAuthProxyRemoteConfiguration(redacted)")
}
func (OAuthProxyRemoteConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauthproxy.InitiationInvalid
}
func (OAuthProxyRemoteConfiguration) MarshalText() ([]byte, error) {
	return nil, oauthproxy.InitiationInvalid
}
