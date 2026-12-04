package oauthserverhttp

import (
	"context"
	"encoding/json"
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

const consentDeletePath = "/v1/oauth-server/consent-delete"

// ConsentDeleter is the issuer's native own-consent withdrawal operation. It
// owns final current authority, original version/replay, and durable completion.
type ConsentDeleter interface {
	ConsentDelete(context.Context, oauth.ConsentDeleteRequest) (oauth.ConsentDeleteResult, error)
}

// ConsentDeleteConfig selects one issuer tenant and its existing ordinary
// cookie. Native and Sessions use the same primary session authority. Rate is
// the shared native secret admission owner. These dependencies and Now remain
// borrowed, concurrency-safe and must outlive the handler. MaximumDuration is
// 1ms..30s and never extends an earlier deadline.
type ConsentDeleteConfig struct {
	Native          ConsentDeleter
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ConsentDeleteConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ConsentDeleteConfig(redacted)"))
}

func (ConsentDeleteConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ConsentDeleteConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewConsentDeleteOperation constructs the canonical optional POST to append to
// the issuer's single oauth-server contribution. It selects no route by itself,
// performs no IO, and starts no work. The original stored X-CSRF-Token and
// current fresh password session must authorize each request, including replay.
func NewConsentDeleteOperation(c ConsentDeleteConfig) (identityhttp.OperationDescriptor, error) {
	invalid := identityhttp.ErrInvalidInput
	native := reflect.ValueOf(c.Native)
	if !native.IsValid() || native.Kind() == reflect.Pointer && native.IsNil() || !c.Sessions.Configured() ||
		!c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.OperationDescriptor{}, invalid
	}
	if _, err := oauth.NewIssuer(string(c.Origin)); err != nil {
		return identityhttp.OperationDescriptor{}, invalid
	}
	issuer, err := url.Parse(string(c.Origin))
	if err != nil {
		return identityhttp.OperationDescriptor{}, invalid
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if c.TenantID == "" || !slices.Contains(c.Network.TenantHosts, identityhttp.TenantHost{Host: host, TenantID: c.TenantID}) {
		return identityhttp.OperationDescriptor{}, invalid
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, invalid
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	handler, err := newConsentDeleteHandler(c, cookie.Name, network, decoder, csrf)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server", OperationID: consentDeleteOperation, Handler: handler,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = consentDeleteWire(cookie.Name)
	return op, nil
}

type consentDeleteInput struct {
	facts     identityhttp.NetworkFacts
	execution oauth.ConsentExecution
	user      identity.UserID
}

func (consentDeleteInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.consentDeleteInput(redacted)"))
}

func (consentDeleteInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (consentDeleteInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newConsentDeleteHandler(c ConsentDeleteConfig, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[consentDeleteInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (consentDeleteInput, error) {
			var in consentDeleteInput
			if r == nil || r.URL == nil || r.URL.Path != consentDeletePath || r.URL.RawPath != "" {
				return in, transport.Failure{Status: 404, Code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return in, transport.Failure{Status: 405, Code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
				return in, invalid
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return in, invalid
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != string(c.Origin) || facts.TenantID() != c.TenantID {
				return in, transport.Failure{Status: 421, Code: "misdirected_request"}
			}
			admission, err := c.Rate.AdmitOAuthConsentDeleteIP(r.Context(), facts)
			if err != nil || !admission.Allowed {
				return in, transport.RateFailure(admission.RetryAfter, err)
			}
			bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
			if err != nil {
				return in, invalid
			}
			if !present {
				return in, denied
			}
			sync, form, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil || form != nil {
				return in, denied
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			var id string
			var version uint64
			if err != nil || len(fields) != 2 || json.Unmarshal(fields["consentID"], &id) != nil || json.Unmarshal(fields["version"], &version) != nil {
				return in, invalid
			}
			command, err := oauth.NewConsentCommand(oauth.ConsentCommandSpec{
				Operation: oauth.ConsentRemove, TenantID: facts.TenantID(), Session: bearer,
				ID: id, Version: version, Origin: facts.Origin(), CSRF: sync, Network: facts.ClientIP().String(),
			})
			if err != nil {
				return in, invalid
			}
			return consentDeleteInput{facts: facts, execution: oauth.ConsentExecution{Command: command}}, nil
		},
		Authenticate: func(r *http.Request, in consentDeleteInput) (consentDeleteInput, error) {
			input := in.execution.Command.Input()
			token, err := session.ParseToken(input.Session.Token())
			if err != nil {
				return consentDeleteInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return consentDeleteInput{}, denied
			}
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return consentDeleteInput{}, identityhttp.ErrUnavailable
			}
			in.execution.Session = observed
			if in.execution.ValidateAt(c.Now()) != nil {
				return consentDeleteInput{}, denied
			}
			bindings, err := observed.Session.Bindings()
			if err != nil || bindings.UserID == "" {
				return consentDeleteInput{}, denied
			}
			in.user = bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in consentDeleteInput) error {
			admission, err := c.Rate.AdmitOAuthConsentDeleteSubject(r.Context(), in.facts, in.user)
			if err != nil || !admission.Allowed {
				return transport.RateFailure(admission.RetryAfter, err)
			}
			if in.execution.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in consentDeleteInput) {
			now := c.Now()
			if in.execution.ValidateAt(now) != nil {
				consentReadReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.execution.Session.ValidUntil().Sub(now))
			defer cancel()
			out, err := c.Native.ConsentDelete(ctx, oauth.ConsentDeleteRequest{Consent: in.execution.Command})
			writeConsentDeleteResult(w, r.WithContext(ctx), out, err)
		},
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			if failure := transport.ProtocolError(err); failure.Status == 405 {
				transport.Reject(w, r, failure)
				return
			}
			consentReadReject(w, r, err)
		},
	})
}
