package oauthserverhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
)

const dynamicRegistrationOperation = "identity.oauth-server.dynamic-register"
const dynamicRegistrationResponseBytes = 256 << 10

var _ oauth.DynamicRegistrar = (*oauth.Service)(nil)

// DynamicRegistrationConfig explicitly enables the finite native RFC7591
// browser profile. Native must be configured for this exact Owner and Origin's
// /oauth2/register audience. No HTTP parameter can choose either. Borrowed
// dependencies outlive the operation; construction performs no IO. Rate uses
// the issuer's existing shared rate.protocol namespace/backend, not a new budget.
// Native retains expiring initial-token authentication, atomic single-use
// consumption, current policy and server-owned command identity; its methods
// must be concurrency-safe and honor the original bounded context.
// MaximumDuration is 1ms..30s and never extends an earlier request deadline.
// Zero Enabled fails closed. No Reference composition or RFC7592 is selected.
type DynamicRegistrationConfig struct {
	Enabled         bool
	Native          oauth.DynamicRegistrar
	Owner           oauth.Owner
	Origin          identityhttp.Origin
	Network         identityhttp.NetworkConfig
	Rate            RateConfig
	MaximumDuration time.Duration
}

func (DynamicRegistrationConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.DynamicRegistrationConfig(redacted)"))
}
func (DynamicRegistrationConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (DynamicRegistrationConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewDynamicRegistrationOperation constructs only POST /oauth2/register.
// Append the descriptor to the issuer's single oauth-server contribution.
// A repeat delivery re-enters native token admission; HTTP does not resurrect
// consumed credentials or create a recovery/management route. Only a fresh,
// known committed confidential result can reveal its original secret once.
func NewDynamicRegistrationOperation(c DynamicRegistrationConfig) (identityhttp.OperationDescriptor, error) {
	var invalid identityhttp.OperationDescriptor
	native := reflect.ValueOf(c.Native)
	owner, err := oauth.NewPlatformOwner(c.Owner.PlatformID())
	if !c.Enabled || !native.IsValid() || native.Kind() == reflect.Pointer && native.IsNil() || err != nil || owner != c.Owner ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return invalid, identityhttp.ErrInvalidInput
	}
	if _, err := oauth.NewIssuer(string(c.Origin)); err != nil {
		return invalid, identityhttp.ErrInvalidInput
	}
	u, err := url.Parse(string(c.Origin))
	if err != nil {
		return invalid, identityhttp.ErrInvalidInput
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	selected := slices.Contains(c.Network.PublicHosts, host)
	for _, binding := range c.Network.TenantHosts {
		selected = selected || binding.Host == host
	}
	if !selected {
		return invalid, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return invalid, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return invalid, err
	}
	rate, err := transport.NewRate(transport.RateConfig(c.Rate), string(c.Origin))
	if err != nil {
		return invalid, err
	}
	handler, err := newDynamicRegistrationHandler(c, network, decoder, rate)
	if err != nil {
		return invalid, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: dynamicRegistrationOperation,
		Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: dynamicRegistrationResponseBytes})
	if err != nil {
		return invalid, err
	}
	op.Wire = dynamicRegistrationWire()
	return op, nil
}

type dynamicRegistrationInput struct {
	request oauth.DynamicRegisterRequest
}

func (dynamicRegistrationInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.dynamicRegistrationInput(redacted)"))
}
func (dynamicRegistrationInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (dynamicRegistrationInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newDynamicRegistrationHandler(c DynamicRegistrationConfig, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, rate *transport.Rate) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_client_metadata"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[dynamicRegistrationInput]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (dynamicRegistrationInput, error) {
			var in dynamicRegistrationInput
			if r == nil || r.URL == nil || r.URL.Path != "/oauth2/register" || r.URL.RawPath != "" {
				return in, transport.Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != http.MethodPost {
				return in, transport.Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
				return in, invalid
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return in, invalid
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != string(c.Origin) {
				return in, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			// This existing admission method is the shared rate.protocol IP240
			// and optional tenant600 owner; no untrusted client ID selects a bucket.
			if retry, err := rate.AdmitBrowserAuthorization(r.Context(), facts); err != nil {
				return in, transport.RateFailure(retry, err)
			}
			bearer, present, err := decoder.Bearer(r, identityhttp.HeaderOptional)
			if err != nil {
				return in, invalid
			}
			if !present {
				return in, oauth.ErrAccessDenied
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil || len(fields) != 7 {
				return in, invalid
			}
			var public *bool
			var scope string
			request := oauth.DynamicRegisterRequest{InitialAccessToken: bearer.Token(), Network: facts.ClientIP().String()}
			if json.Unmarshal(fields["public"], &public) != nil || public == nil ||
				json.Unmarshal(fields["redirect_uris"], &request.RedirectURIs) != nil || request.RedirectURIs == nil ||
				json.Unmarshal(fields["grant_types"], &request.GrantTypes) != nil || request.GrantTypes == nil ||
				json.Unmarshal(fields["response_types"], &request.ResponseTypes) != nil || request.ResponseTypes == nil ||
				json.Unmarshal(fields["token_endpoint_auth_method"], &request.AuthenticationMethod) != nil ||
				json.Unmarshal(fields["scope"], &scope) != nil || json.Unmarshal(fields["client_name"], &request.ClientName) != nil {
				return in, invalid
			}
			request.Public = *public
			// Preserve scope duplicates/empty members for native rejection; Fields
			// would silently normalize malformed or noncanonical scope strings.
			request.Scopes = strings.Split(scope, " ")
			if _, err := oauth.NewRedirectPolicy(request.RedirectURIs); err != nil {
				return in, transport.Failure{Status: 400, Code: "invalid_redirect_uri"}
			}
			if len(request.Scopes) > 16 || len(request.ClientName) > 256 || len(request.GrantTypes) != 2 || len(request.ResponseTypes) != 1 {
				return in, invalid
			}
			in.request = request
			return in, nil
		},
		Authenticate: func(_ *http.Request, in dynamicRegistrationInput) (dynamicRegistrationInput, error) { return in, nil },
		Admit:        func(r *http.Request, _ dynamicRegistrationInput) error { return r.Context().Err() },
		Handle: func(w http.ResponseWriter, r *http.Request, in dynamicRegistrationInput) {
			out, err := c.Native.DynamicRegister(r.Context(), in.request)
			writeDynamicRegistrationResult(w, r, c.Owner, in.request, out, err)
		}, Reject: dynamicRegistrationReject})
}

func dynamicRegistrationReject(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, oauth.ErrAccessDenied) || errors.Is(err, oauth.ErrInvalidClient) || errors.Is(err, oauth.ErrInvalidGrant) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="oauth2", error="invalid_token"`)
		transport.WriteJSON(w, http.StatusUnauthorized, struct {
			Error string `json:"error"`
		}{"invalid_token"})
		return
	}
	if errors.Is(err, oauth.ErrInvalidScope) || errors.Is(err, oauth.ErrInvalidRequest) {
		err = transport.Failure{Status: 400, Code: "invalid_client_metadata"}
	}
	transport.Reject(w, r, err)
}

func writeDynamicRegistrationResult(w http.ResponseWriter, r *http.Request, owner oauth.Owner, request oauth.DynamicRegisterRequest, out oauth.DynamicRegisterResult, err error) {
	if r.Context().Err() != nil || out.Completion.Outcome == identity.CommitOutcomeUnknown || out.Completion.Outcome == identity.CommitOutcomeCommitted && err != nil {
		dynamicRegistrationReject(w, r, oauth.ErrUnavailable)
		return
	}
	if err != nil || r.Context().Err() != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.Completion.CommandID == "" {
		if err == nil {
			err = oauth.ErrUnavailable
		}
		dynamicRegistrationReject(w, r, err)
		return
	}
	client, err := oauth.ValidateClient(out.Client)
	redirects, scopes := slices.Clone(request.RedirectURIs), slices.Clone(request.Scopes)
	slices.Sort(redirects)
	slices.Sort(scopes)
	if err != nil || client.Owner != owner || client.Public != request.Public || client.AuthenticationMethod != request.AuthenticationMethod ||
		client.DeviceAuthorization || client.HumanCodeExchange || client.APIKeyExchange || client.Workload != nil || client.SubjectRegistration != nil || len(client.PostLogoutRedirects) != 0 ||
		!slices.Equal(client.Redirects, redirects) || !slices.Equal(client.Scopes, scopes) || out.ClientName != request.ClientName {
		dynamicRegistrationReject(w, r, oauth.ErrUnavailable)
		return
	}
	body := struct {
		ClientID      string   `json:"client_id"`
		Public        bool     `json:"public"`
		Redirects     []string `json:"redirect_uris"`
		Grants        []string `json:"grant_types"`
		Responses     []string `json:"response_types"`
		Method        string   `json:"token_endpoint_auth_method"`
		Scope         string   `json:"scope"`
		Name          string   `json:"client_name"`
		Secret        string   `json:"client_secret,omitempty"`
		SecretExpires *int64   `json:"client_secret_expires_at,omitempty"`
	}{ClientID: client.ID, Public: client.Public, Redirects: client.Redirects, Grants: []string{"authorization_code", "refresh_token"}, Responses: []string{"code"}, Method: client.AuthenticationMethod, Scope: strings.Join(client.Scopes, " "), Name: out.ClientName}
	if !client.Public && !out.Completion.Replayed {
		body.Secret, err = out.ClientSecret.Reveal()
		if err != nil {
			dynamicRegistrationReject(w, r, oauth.ErrUnavailable)
			return
		}
		// RFC7591 section3.2.1 requires expiry when issuing a secret. The
		// native managed-client current secret has no scheduled expiration.
		body.SecretExpires = new(int64)
	}
	wire, err := json.Marshal(body)
	if err != nil || len(wire) > dynamicRegistrationResponseBytes || r.Context().Err() != nil {
		dynamicRegistrationReject(w, r, oauth.ErrUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(wire)
}
