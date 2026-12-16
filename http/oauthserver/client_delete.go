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
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const clientDeleteOperation = "identity.oauth-server.client-delete"
const clientDeletePath = "/v1/oauth-server/client-delete"

// ClientDeleter is the native exact managed-client/version withdrawal owner.
// Implementations retain current platform-management permission, original
// session/CSRF custody and durable preparation, completion and keyed replay.
type ClientDeleter interface {
	ClientDelete(context.Context, oauth.ClientManagementRequest) (oauth.ClientManagementResult, error)
}

// ClientDeleteConfig explicitly selects managed-client withdrawal for one
// configured platform owner and issuer tenant. Native and Sessions must share
// their primary session authority. AdminRate is the existing shared atomic
// administrative admission owner, not an independent budget. Dependencies and
// Now are borrowed, concurrency-safe and outlive the handler. MaximumDuration
// is 1ms..30s and never extends an earlier request or session deadline.
type ClientDeleteConfig struct {
	Native          ClientDeleter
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

func (ClientDeleteConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ClientDeleteConfig(redacted)"))
}
func (ClientDeleteConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ClientDeleteConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewClientDeleteOperation constructs only the optional keyed POST. Append it
// to the issuer's single oauth-server contribution. Construction performs no IO,
// starts no goroutines and owns no resources. Each delivery, including replay,
// requires the original cookie, synchronizer, fresh ordinary password primary
// and original Idempotency-Key; native current management authority still decides.
func NewClientDeleteOperation(c ClientDeleteConfig) (identityhttp.OperationDescriptor, error) {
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
	handler, err := newClientDeleteHandler(c, cookie.Name, network, decoder, csrf)
	if err != nil {
		return invalid, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server", OperationID: clientDeleteOperation, Handler: handler,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return invalid, err
	}
	op.Wire = clientDeleteWire(cookie.Name)
	return op, nil
}

type clientDeleteInput struct {
	facts     identityhttp.NetworkFacts
	execution oauth.ClientManagementExecution
	user      identity.UserID
}

func (clientDeleteInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.clientDeleteInput(redacted)"))
}
func (clientDeleteInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (clientDeleteInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newClientDeleteHandler(c ClientDeleteConfig, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[clientDeleteInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (clientDeleteInput, error) {
			var in clientDeleteInput
			if r == nil || r.URL == nil || r.URL.Path != clientDeletePath || r.URL.RawPath != "" {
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
			if err != nil || len(fields) != 2 || json.Unmarshal(fields["clientID"], &clientID) != nil || json.Unmarshal(fields["version"], &version) != nil ||
				!strings.HasPrefix(clientID, oauth.ManagedClientPrefix) || version == 0 || version == ^uint64(0) {
				return in, invalid
			}
			// Native managed IDs use the same canonical subject-sized suffix as
			// clientReadProjection; never infer or look up a missing selector.
			if _, err := identity.ParseSubjectID(strings.TrimPrefix(clientID, oauth.ManagedClientPrefix)); err != nil {
				return in, invalid
			}
			in.facts = facts
			in.execution = oauth.ClientManagementExecution{Delete: true, Request: oauth.ClientManagementRequest{
				Owner: c.Owner, TenantID: facts.TenantID(), Session: bearer, CSRF: sync,
				Origin: facts.Origin(), Network: facts.ClientIP().String(), RequestKey: key,
				ClientID: clientID, Version: version,
			}}
			return in, nil
		},
		Authenticate: func(r *http.Request, in clientDeleteInput) (clientDeleteInput, error) {
			token, err := session.ParseToken(in.execution.Request.Session.Token())
			if err != nil {
				return clientDeleteInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return clientDeleteInput{}, denied
			}
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return clientDeleteInput{}, identityhttp.ErrUnavailable
			}
			in.execution.Session = observed
			if in.execution.ValidateAt(c.Now()) != nil {
				return clientDeleteInput{}, denied
			}
			bindings, err := observed.Session.Bindings()
			if err != nil || bindings.UserID == "" {
				return clientDeleteInput{}, denied
			}
			in.user = bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in clientDeleteInput) error {
			retry, err := c.AdminRate.AdmitOAuthClientDelete(r.Context(), in.facts, in.user)
			if err != nil {
				return transport.RateFailure(retry, err)
			}
			if in.execution.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in clientDeleteInput) {
			now := c.Now()
			if in.execution.ValidateAt(now) != nil {
				clientDeleteReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.execution.Session.ValidUntil().Sub(now))
			defer cancel()
			out, err := c.Native.ClientDelete(ctx, in.execution.Request)
			if in.execution.ValidateAt(c.Now()) != nil && err == nil {
				err = oauth.ErrAccessDenied
			}
			writeClientDeleteResult(w, r.WithContext(ctx), out, err)
		},
		Reject: clientDeleteReject,
	})
}

func clientDeleteReject(w http.ResponseWriter, r *http.Request, err error) {
	if transport.ProtocolError(err).Status == http.StatusMethodNotAllowed {
		transport.Reject(w, r, err)
		return
	}
	consentReadReject(w, r, err)
}

func writeClientDeleteResult(w http.ResponseWriter, r *http.Request, out oauth.ClientManagementResult, err error) {
	completion, ok := acknowledgeConsentMutation(w, r, out.Completion.Outcome == identity.CommitOutcomeCommitted, out.Completion, err)
	if !ok {
		return
	}
	// ClientDelete's native completion, not returned client metadata or secret
	// custody, acknowledges withdrawal. Recovery stays with that native owner.
	transport.WriteJSON(w, http.StatusOK, struct {
		Deleted    bool                    `json:"deleted"`
		Completion consentDeleteCompletion `json:"completion"`
	}{Deleted: true, Completion: completion})
}
