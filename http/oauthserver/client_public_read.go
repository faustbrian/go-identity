package oauthserverhttp

import (
	"context"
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
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const clientPublicReadOperation = "identity.oauth-server.client-get-public"

// The native public projection contains only a client identifier (at most 128
// bytes) and its public/confidential boolean, inside one result envelope.
const clientPublicReadResponseBytes = 4096

// ClientPublicMetadataReader is the native Service's authenticated public-read
// port. Implementations retain original session, configured tenant, current
// registration and bounded absent/disabled equivalence. They must not substitute
// management authorization or credential-bearing protocol lookup. Methods must
// support concurrent bounded use and return no private registration metadata.
type ClientPublicMetadataReader interface {
	ClientGetPublic(context.Context, oauth.ClientGetPublicRequest) (oauth.ClientGetPublicResult, error)
}

// ClientPublicReadConfig explicitly selects authenticated public metadata for
// one issuer tenant, not anonymous/prelogin or private management reads. Native
// and Sessions must use the same primary session authority. Sessions supplies
// the current subject for safe rate admission; Native independently checks the
// original cookie and registration without owner/admin or mutation freshness.
// Borrowed owners and Now must be concurrency-safe and outlive the handler.
// MaximumDuration is 1ms..30s; an earlier request/session deadline always wins.
type ClientPublicReadConfig struct {
	Native          ClientPublicMetadataReader
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	SafeRate        *identityhttp.SafeRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ClientPublicReadConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ClientPublicReadConfig(redacted)"))
}
func (ClientPublicReadConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ClientPublicReadConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewClientPublicReadOperations returns only the canonical authenticated
// client-get-public descriptor. Append it to the issuer's single oauth-server
// contribution. No prelogin, private metadata, mutation or grant is selected.
// Construction performs no IO, starts no goroutines and owns no resources.
func NewClientPublicReadOperations(c ClientPublicReadConfig) ([]identityhttp.OperationDescriptor, error) {
	native := reflect.ValueOf(c.Native)
	if !native.IsValid() || native.Kind() == reflect.Pointer && native.IsNil() ||
		!c.Sessions.Configured() || !c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	if _, err := oauth.NewIssuer(string(c.Origin)); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	issuer, err := url.Parse(string(c.Origin))
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if c.TenantID == "" || !slices.Contains(c.Network.TenantHosts, identityhttp.TenantHost{Host: host, TenantID: c.TenantID}) {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	handler, err := newClientPublicReadHandler(c, cookie.Name, network, decoder)
	if err != nil {
		return nil, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server", OperationID: clientPublicReadOperation, Handler: handler,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: clientPublicReadResponseBytes,
	})
	if err != nil {
		return nil, err
	}
	op.Wire = clientPublicReadWire(cookie.Name)
	return []identityhttp.OperationDescriptor{op}, nil
}

type clientPublicReadInput struct {
	facts   identityhttp.NetworkFacts
	request oauth.ClientGetPublicRequest
	owner   session.GetResult
	user    identity.UserID
}

func (clientPublicReadInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.clientPublicReadInput(redacted)"))
}
func (clientPublicReadInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (clientPublicReadInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newClientPublicReadHandler(c ClientPublicReadConfig, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[clientPublicReadInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (clientPublicReadInput, error) {
			var in clientPublicReadInput
			if r == nil || r.URL == nil || r.URL.Path != "/v1/oauth-server/client-get-public" || r.URL.RawPath != "" {
				return in, transport.Failure{Status: 404, Code: "not_found"}
			}
			if r.Method != http.MethodGet {
				return in, transport.Failure{Status: 405, Code: "method_not_allowed"}
			}
			if r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
				return in, invalid
			}
			for header := range r.Header {
				if strings.EqualFold(header, "Content-Type") || strings.EqualFold(header, "X-CSRF-Token") {
					return in, invalid
				}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return in, invalid
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != string(c.Origin) || facts.TenantID() != c.TenantID {
				return in, transport.Failure{Status: 421, Code: "misdirected_request"}
			}
			query, err := decoder.Query(r)
			if err != nil {
				return in, invalid
			}
			id := query.Get("clientID")
			if len(query) != 1 || !strings.HasPrefix(id, oauth.ManagedClientPrefix) {
				return in, invalid
			}
			// The selected native public-read profile accepts canonical managed
			// client IDs only; this checks syntax, never current registration.
			if _, err := identity.ParseSubjectID(strings.TrimPrefix(id, oauth.ManagedClientPrefix)); err != nil {
				return in, invalid
			}
			bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
			if err != nil {
				return in, invalid
			}
			if !present {
				return in, denied
			}
			return clientPublicReadInput{facts: facts, request: oauth.ClientGetPublicRequest{
				TenantID: facts.TenantID(), Session: bearer, ClientID: id,
			}}, nil
		},
		Authenticate: func(r *http.Request, in clientPublicReadInput) (clientPublicReadInput, error) {
			token, err := session.ParseToken(in.request.Session.Token())
			if err != nil {
				return clientPublicReadInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return clientPublicReadInput{}, denied
			}
			owner, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return clientPublicReadInput{}, identityhttp.ErrUnavailable
			}
			if owner.ValidateAt(c.Now()) != nil {
				return clientPublicReadInput{}, denied
			}
			bindings, err := owner.Session.Bindings()
			if err != nil || bindings.TenantID != in.facts.TenantID() || bindings.UserID == "" {
				return clientPublicReadInput{}, denied
			}
			in.owner, in.user = owner, bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in clientPublicReadInput) error {
			observed, err := c.SafeRate.Admit(r.Context(), in.facts, clientPublicReadOperation, in.user)
			if err != nil || !observed.Allowed {
				return transport.RateFailure(observed.RetryAfter, err)
			}
			if in.owner.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in clientPublicReadInput) {
			now := c.Now()
			if in.owner.ValidateAt(now) != nil {
				clientPublicReadReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.owner.ValidUntil().Sub(now))
			defer cancel()
			if ctx.Err() != nil {
				clientPublicReadReject(w, r, denied)
				return
			}
			out, err := c.Native.ClientGetPublic(ctx, in.request)
			if err != nil {
				clientPublicReadReject(w, r, err)
				return
			}
			if out.Client.ClientID != in.request.ClientID {
				clientPublicReadReject(w, r, oauth.ErrUnavailable)
				return
			}
			// Construct only the agreed native public projection. Do not copy a
			// private Client or use management/authentication metadata here.
			result := oauth.ClientGetPublicResult{Client: oauth.PublicClientProjection{ClientID: out.Client.ClientID, Public: out.Client.Public}}
			body, err := json.Marshal(result)
			if err != nil || len(body) > clientPublicReadResponseBytes {
				clientPublicReadReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if ctx.Err() != nil || in.owner.ValidateAt(c.Now()) != nil {
				clientPublicReadReject(w, r, denied)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		},
		Reject: clientPublicReadReject,
	})
}

func clientPublicReadReject(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, oauth.ErrInvalidClient) {
		// Native current registration makes unknown, disabled and withheld
		// equivalent. This session endpoint must not issue a Basic challenge.
		consentReadReject(w, r, transport.Failure{Status: http.StatusNotFound, Code: "not_found"})
		return
	}
	consentReadReject(w, r, err)
}
