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

const clientRotateSecretOperation = "identity.oauth-server.client-rotate-secret"
const clientRotateSecretPath = "/v1/oauth-server/client-rotate-secret"

// ClientSecretRotationOwner is the native managed-client secret rotation
// boundary. Implementations retain current owner/admin permission, exact-version
// preparation, overlap retirement, durable completion and original keyed replay.
// The native Service, not its lower storage rotator, implements this port.
type ClientSecretRotationOwner interface {
	ClientRotateSecret(context.Context, oauth.ClientSecretRotationRequest) (oauth.ClientSecretRotationResult, error)
}

// ClientRotateSecretConfig explicitly selects managed confidential-client
// rotation for one platform owner and issuer tenant. Native and Sessions share
// their primary session authority. Rate is the existing shared rate.secret
// owner, not a separate administrative budget. All dependencies and Now remain
// borrowed, concurrency-safe and outlive the handler. MaximumDuration is
// 1ms..30s and never extends an earlier request or original session deadline.
type ClientRotateSecretConfig struct {
	Native          ClientSecretRotationOwner
	Owner           oauth.Owner
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ClientRotateSecretConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ClientRotateSecretConfig(redacted)"))
}
func (ClientRotateSecretConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ClientRotateSecretConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewClientRotateSecretOperation constructs only the optional canonical POST.
// Append it to the issuer's single oauth-server contribution. Construction does
// no IO, starts no goroutines and owns no resources. Every delivery, including
// replay, requires the original cookie, stored synchronizer, fresh ordinary
// password primary and original Idempotency-Key. Overlap is explicit in the
// request; selecting rotation does not select client issuance or other routes.
func NewClientRotateSecretOperation(c ClientRotateSecretConfig) (identityhttp.OperationDescriptor, error) {
	invalid := identityhttp.OperationDescriptor{}
	native := reflect.ValueOf(c.Native)
	owner, err := oauth.NewPlatformOwner(c.Owner.PlatformID())
	if !native.IsValid() || native.Kind() == reflect.Pointer && native.IsNil() || err != nil || owner != c.Owner ||
		!c.Sessions.Configured() || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	handler, err := newClientRotateSecretHandler(c, cookie.Name, network, decoder, csrf)
	if err != nil {
		return invalid, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server", OperationID: clientRotateSecretOperation, Handler: handler,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: clientReadResponseBytes,
	})
	if err != nil {
		return invalid, err
	}
	op.Wire = clientRotateSecretWire(cookie.Name)
	return op, nil
}

type clientRotateSecretInput struct {
	facts     identityhttp.NetworkFacts
	execution oauth.ClientSecretRotationExecution
	user      identity.UserID
}

func (clientRotateSecretInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.clientRotateSecretInput(redacted)"))
}
func (clientRotateSecretInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (clientRotateSecretInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newClientRotateSecretHandler(c ClientRotateSecretConfig, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[clientRotateSecretInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (clientRotateSecretInput, error) {
			var in clientRotateSecretInput
			if r == nil || r.URL == nil || r.URL.Path != clientRotateSecretPath || r.URL.RawPath != "" {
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
			var clientID string
			var version uint64
			var overlapMicroseconds *uint64
			if err != nil || len(fields) != 3 || json.Unmarshal(fields["clientID"], &clientID) != nil ||
				json.Unmarshal(fields["version"], &version) != nil || version == 0 || version == ^uint64(0) ||
				json.Unmarshal(fields["overlapMicroseconds"], &overlapMicroseconds) != nil || overlapMicroseconds == nil ||
				*overlapMicroseconds > uint64((24*time.Hour)/time.Microsecond) || !strings.HasPrefix(clientID, oauth.ManagedClientPrefix) {
				return in, invalid
			}
			if _, err := identity.ParseSubjectID(strings.TrimPrefix(clientID, oauth.ManagedClientPrefix)); err != nil {
				return in, invalid
			}
			// Native client_rotation.go requires explicit [0,24h] overlap at
			// microsecond precision, preserving exclusive PostgreSQL expiry.
			in.execution.Request = oauth.ClientSecretRotationRequest{
				Management: oauth.ClientManagementRequest{
					Owner: c.Owner, TenantID: facts.TenantID(), Session: bearer, CSRF: sync,
					Origin: facts.Origin(), Network: facts.ClientIP().String(), RequestKey: key,
					ClientID: clientID, Version: version,
				},
				Overlap: time.Duration(*overlapMicroseconds) * time.Microsecond,
			}
			in.facts = facts
			return in, nil
		},
		Authenticate: func(r *http.Request, in clientRotateSecretInput) (clientRotateSecretInput, error) {
			token, err := session.ParseToken(in.execution.Request.Management.Session.Token())
			if err != nil {
				return clientRotateSecretInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return clientRotateSecretInput{}, denied
			}
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return clientRotateSecretInput{}, identityhttp.ErrUnavailable
			}
			in.execution.Session = observed
			if in.execution.ValidateAt(c.Now()) != nil {
				return clientRotateSecretInput{}, denied
			}
			bindings, err := observed.Session.Bindings()
			if err != nil || bindings.UserID == "" {
				return clientRotateSecretInput{}, denied
			}
			in.user = bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in clientRotateSecretInput) error {
			admission, err := c.Rate.Admit(r.Context(), in.facts, identityhttp.KeyedSecretRateRequest{
				OperationID: clientRotateSecretOperation, UserID: in.user, IdempotencyKey: in.execution.Request.Management.RequestKey,
			})
			if err != nil {
				return transport.RateFailure(admission.RetryAfter, err)
			}
			if in.execution.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in clientRotateSecretInput) {
			now := c.Now()
			if in.execution.ValidateAt(now) != nil {
				clientDeleteReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.execution.Session.ValidUntil().Sub(now))
			defer cancel()
			out, err := c.Native.ClientRotateSecret(ctx, in.execution.Request)
			if in.execution.ValidateAt(c.Now()) != nil && err == nil {
				err = oauth.ErrAccessDenied
			}
			writeClientRotateSecretResult(w, r.WithContext(ctx), in.execution.Request, out, err)
		},
		Reject: clientDeleteReject,
	})
}

func writeClientRotateSecretResult(w http.ResponseWriter, r *http.Request, request oauth.ClientSecretRotationRequest, out oauth.ClientSecretRotationResult, err error) {
	completion, ok := acknowledgeConsentMutation(w, r, out.Completion.Outcome == identity.CommitOutcomeCommitted, out.Completion, err)
	if !ok {
		return
	}
	client, err := clientReadProjection(out.Client, request.Management.Owner)
	if err != nil || client.ID != request.Management.ClientID || client.Version != request.Management.Version+1 || client.Public ||
		client.AuthenticationMethod != "client_secret_basic" || (request.Overlap == 0) != out.PredecessorExpiresAt.IsZero() {
		clientDeleteReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return
	}
	secret := ""
	if !completion.Replayed {
		secret, err = out.Secret.Reveal()
		if err != nil {
			clientDeleteReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
			return
		}
	}
	var predecessor *time.Time
	if !out.PredecessorExpiresAt.IsZero() {
		predecessor = &out.PredecessorExpiresAt
	}
	body, err := json.Marshal(struct {
		Client               clientReadItem          `json:"client"`
		ClientSecret         string                  `json:"clientSecret,omitempty"`
		PredecessorExpiresAt *time.Time              `json:"predecessorExpiresAt,omitempty"`
		Completion           consentDeleteCompletion `json:"completion"`
	}{Client: client, ClientSecret: secret, PredecessorExpiresAt: predecessor, Completion: completion})
	if err != nil || len(body) > clientReadResponseBytes || r.Context().Err() != nil {
		clientDeleteReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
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
