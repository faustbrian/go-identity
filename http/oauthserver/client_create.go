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
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const clientCreateOperation = "identity.oauth-server.client-create"
const clientCreatePath = "/v1/oauth-server/client-create"

// ClientCreator is the native managed-client creation boundary. Implementations
// must retain current platform-management permission, original session/CSRF,
// immutable policy ceilings, durable request-key preparation and protected audit.
// Only known fresh confidential issuance may return reveal-once secret custody.
type ClientCreator interface {
	ClientCreate(context.Context, oauth.ClientManagementRequest) (oauth.ClientManagementResult, error)
}

// ClientCreateConfig explicitly selects default-subject browser Basic/public
// creation for one configured platform owner and issuer tenant. Native and
// Sessions must share their primary session authority. AdminRate must be the
// existing shared administrative admission owner, not a new independent budget.
// Dependencies and Now are borrowed, concurrency-safe and outlive the handler.
// MaximumDuration is 1ms..30s and never extends an earlier request deadline.
// This selects no device, workload, pairwise, RFC7591 registration or default route.
type ClientCreateConfig struct {
	Native          ClientCreator
	Owner           oauth.Owner
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	AdminRate       *organizationhttp.AdminRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ClientCreateConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ClientCreateConfig(redacted)"))
}
func (ClientCreateConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ClientCreateConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewClientCreateOperation constructs only the optional canonical keyed POST.
// Append it to the issuer's single oauth-server contribution. Construction does
// no IO, starts no goroutines and owns no resources. Every delivery, including a
// retry, requires the original cookie, synchronizer and fresh password primary.
func NewClientCreateOperation(c ClientCreateConfig) (identityhttp.OperationDescriptor, error) {
	invalid := identityhttp.OperationDescriptor{}
	native := reflect.ValueOf(c.Native)
	owner, err := oauth.NewPlatformOwner(c.Owner.PlatformID())
	if !native.IsValid() || native.Kind() == reflect.Pointer && native.IsNil() || err != nil || owner != c.Owner ||
		!c.Sessions.Configured() || !c.AdminRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return invalid, identityhttp.ErrInvalidInput
	}
	if _, err := oauth.NewIssuer(string(c.Origin)); err != nil {
		return invalid, identityhttp.ErrInvalidInput
	}
	issuer, err := url.Parse(string(c.Origin))
	if err != nil {
		return invalid, identityhttp.ErrInvalidInput
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if c.TenantID == "" || !slices.Contains(c.Network.TenantHosts, identityhttp.TenantHost{Host: host, TenantID: c.TenantID}) {
		return invalid, identityhttp.ErrInvalidInput
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return invalid, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return invalid, err
	}
	handler, err := newClientCreateHandler(c, cookie.Name, network, decoder, csrf)
	if err != nil {
		return invalid, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server", OperationID: clientCreateOperation, Handler: handler,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		// Native registration bounds two sets of 16 redirects at 2048 bytes each;
		// JSON escaping can expand these, as in the existing client read profile.
		MaximumSerializedBytes: clientReadResponseBytes,
	})
	if err != nil {
		return invalid, err
	}
	op.Wire = clientCreateWire(cookie.Name)
	return op, nil
}

type clientCreateInput struct {
	facts     identityhttp.NetworkFacts
	execution oauth.ClientManagementExecution
	user      identity.UserID
}

func (clientCreateInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.clientCreateInput(redacted)"))
}
func (clientCreateInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (clientCreateInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newClientCreateHandler(c ClientCreateConfig, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[clientCreateInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (clientCreateInput, error) {
			var in clientCreateInput
			if r == nil || r.URL == nil || r.URL.Path != clientCreatePath || r.URL.RawPath != "" {
				return in, transport.Failure{Status: 404, Code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return in, transport.Failure{Status: 405, Code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
				return in, invalid
			}
			key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil {
				return in, invalid
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != string(c.Origin) || facts.TenantID() != c.TenantID {
				return in, transport.Failure{Status: 421, Code: "misdirected_request"}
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
			if err != nil || len(fields) != 4 {
				return in, invalid
			}
			request := oauth.ClientManagementRequest{Owner: c.Owner, TenantID: facts.TenantID(), Session: bearer, CSRF: sync,
				Origin: facts.Origin(), Network: facts.ClientIP().String(), RequestKey: key}
			var public *bool
			if json.Unmarshal(fields["public"], &public) != nil || public == nil ||
				json.Unmarshal(fields["redirects"], &request.Redirects) != nil || json.Unmarshal(fields["scopes"], &request.Scopes) != nil ||
				json.Unmarshal(fields["postLogoutRedirects"], &request.PostLogoutRedirects) != nil || request.Redirects == nil || request.Scopes == nil || request.PostLogoutRedirects == nil {
				return in, invalid
			}
			request.Public = *public
			// These are native structural bounds, not an HTTP-owned scope or
			// redirect allowlist. Native current configured ceilings still decide.
			if _, err := oauth.NewRedirectPolicy(request.Redirects); err != nil {
				return in, invalid
			}
			if len(request.PostLogoutRedirects) != 0 {
				if _, err := oauth.NewRedirectPolicy(request.PostLogoutRedirects); err != nil {
					return in, invalid
				}
			}
			if len(request.Scopes) < 1 || len(request.Scopes) > 16 {
				return in, invalid
			}
			for _, scope := range request.Scopes {
				if len(scope) < 1 || len(scope) > 128 {
					return in, invalid
				}
			}
			// Native registration preparation sorts all three sets. Retain the
			// same canonical ordering when comparing its returned projection.
			slices.Sort(request.Redirects)
			slices.Sort(request.Scopes)
			slices.Sort(request.PostLogoutRedirects)
			in.facts, in.execution.Request = facts, request
			return in, nil
		},
		Authenticate: func(r *http.Request, in clientCreateInput) (clientCreateInput, error) {
			token, err := session.ParseToken(in.execution.Request.Session.Token())
			if err != nil {
				return clientCreateInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return clientCreateInput{}, denied
			}
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return clientCreateInput{}, identityhttp.ErrUnavailable
			}
			in.execution.Session = observed
			if in.execution.ValidateAt(c.Now()) != nil {
				return clientCreateInput{}, denied
			}
			bindings, err := observed.Session.Bindings()
			if err != nil || bindings.UserID == "" {
				return clientCreateInput{}, denied
			}
			in.user = bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in clientCreateInput) error {
			retry, err := c.AdminRate.AdmitOAuthClientCreate(r.Context(), in.facts, in.user)
			if err != nil {
				return transport.RateFailure(retry, err)
			}
			if in.execution.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in clientCreateInput) {
			now := c.Now()
			if in.execution.ValidateAt(now) != nil {
				clientCreateReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.execution.Session.ValidUntil().Sub(now))
			defer cancel()
			out, err := c.Native.ClientCreate(ctx, in.execution.Request)
			if in.execution.ValidateAt(c.Now()) != nil && err == nil {
				err = oauth.ErrAccessDenied
			}
			writeClientCreateResult(w, r.WithContext(ctx), in.execution.Request, out, err)
		},
		Reject: clientCreateReject,
	})
}

func clientCreateReject(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, oauth.ErrInvalidScope) {
		transport.Reject(w, r, transport.Failure{Status: 400, Code: "invalid_scope"})
		return
	}
	if transport.ProtocolError(err).Status == 405 {
		transport.Reject(w, r, err)
		return
	}
	consentReadReject(w, r, err)
}

func writeClientCreateResult(w http.ResponseWriter, r *http.Request, request oauth.ClientManagementRequest, out oauth.ClientManagementResult, err error) {
	if errors.Is(err, oauth.ErrInvalidScope) && out.Completion.Outcome == identity.CommitOutcomeInvalid {
		clientCreateReject(w, r, err)
		return
	}
	completion, ok := acknowledgeConsentMutation(w, r, out.Completion.Outcome == identity.CommitOutcomeCommitted, out.Completion, err)
	if !ok {
		return
	}
	client, err := clientReadProjection(out.Client, request.Owner)
	if err != nil || out.Client.Public != request.Public || out.Client.DeviceAuthorization || out.Client.Workload != nil || out.Client.SubjectRegistration != nil ||
		!slices.Equal(out.Client.Redirects, request.Redirects) || !slices.Equal(out.Client.Scopes, request.Scopes) || !slices.Equal(out.Client.PostLogoutRedirects, request.PostLogoutRedirects) {
		clientCreateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return
	}
	secret := ""
	if !request.Public && !completion.Replayed {
		secret, err = out.Secret.Reveal()
		if err != nil {
			clientCreateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
			return
		}
	}
	if r.Context().Err() != nil {
		clientCreateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return
	}
	body, err := json.Marshal(struct {
		Client       clientReadItem          `json:"client"`
		ClientSecret string                  `json:"clientSecret,omitempty"`
		Completion   consentDeleteCompletion `json:"completion"`
	}{Client: client, ClientSecret: secret, Completion: completion})
	if err != nil || len(body) > clientReadResponseBytes {
		clientCreateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
