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

const clientUpdateOperation = "identity.oauth-server.client-update"
const clientUpdatePath = "/v1/oauth-server/client-update"

// ClientUpdater is the native managed-client metadata replacement boundary.
// Implementations retain current platform-management permission, original
// session/CSRF, immutable policy ceilings, exact-version mutation and durable
// keyed recovery. Updates never generate or disclose client secrets.
type ClientUpdater interface {
	ClientUpdate(context.Context, oauth.ClientUpdateRequest) (oauth.ClientUpdateResult, error)
}

// ClientUpdateConfig explicitly selects managed Basic/public client
// metadata replacement for one configured platform owner and issuer tenant.
// Native and Sessions must share their primary session authority. AdminRate is the
// existing shared administrative admission owner, not a new independent budget.
// Dependencies and Now are borrowed, concurrency-safe and outlive the handler.
// MaximumDuration is 1ms..30s and never extends an earlier request deadline.
// Native policy owns permitted scopes, OIDC replacement selections and retention
// of existing device capability or subject registration. Request inputs cannot
// change those profiles. This selects no issuance flow or default route.
type ClientUpdateConfig struct {
	Native          ClientUpdater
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

func (ClientUpdateConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ClientUpdateConfig(redacted)"))
}
func (ClientUpdateConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ClientUpdateConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewClientUpdateOperation constructs only the optional canonical keyed POST.
// Append it to the issuer's single oauth-server contribution. Construction does
// no IO, starts no goroutines and owns no resources. Every delivery, including a
// retry, requires the original cookie, synchronizer and fresh password primary.
func NewClientUpdateOperation(c ClientUpdateConfig) (identityhttp.OperationDescriptor, error) {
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
	handler, err := newClientUpdateHandler(c, cookie.Name, network, decoder, csrf)
	if err != nil {
		return invalid, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server", OperationID: clientUpdateOperation, Handler: handler,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		// Native registration bounds two sets of 16 redirects at 2048 bytes each;
		// JSON escaping can expand these, as in the existing client read profile.
		MaximumSerializedBytes: clientReadResponseBytes,
	})
	if err != nil {
		return invalid, err
	}
	op.Wire = clientUpdateWire(cookie.Name)
	return op, nil
}

type clientUpdateInput struct {
	facts     identityhttp.NetworkFacts
	execution oauth.ClientUpdateExecution
	user      identity.UserID
}

func (clientUpdateInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.clientUpdateInput(redacted)"))
}
func (clientUpdateInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (clientUpdateInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newClientUpdateHandler(c ClientUpdateConfig, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[clientUpdateInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (clientUpdateInput, error) {
			var in clientUpdateInput
			if r == nil || r.URL == nil || r.URL.Path != clientUpdatePath || r.URL.RawPath != "" {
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
			if err != nil || len(fields) != 6 {
				return in, invalid
			}
			request := oauth.ClientUpdateRequest{Management: oauth.ClientManagementRequest{
				Owner: c.Owner, TenantID: facts.TenantID(), Session: bearer, CSRF: sync,
				Origin: facts.Origin(), Network: facts.ClientIP().String(), RequestKey: key,
			}}
			var public *bool
			if json.Unmarshal(fields["clientID"], &request.Management.ClientID) != nil ||
				json.Unmarshal(fields["version"], &request.Management.Version) != nil ||
				json.Unmarshal(fields["public"], &public) != nil || public == nil ||
				json.Unmarshal(fields["redirects"], &request.Redirects) != nil || json.Unmarshal(fields["scopes"], &request.Scopes) != nil ||
				json.Unmarshal(fields["postLogoutRedirects"], &request.PostLogoutRedirects) != nil || request.Redirects == nil || request.Scopes == nil || request.PostLogoutRedirects == nil {
				return in, invalid
			}
			request.Management.Public = *public
			if !strings.HasPrefix(request.Management.ClientID, oauth.ManagedClientPrefix) || request.Management.Version == 0 || request.Management.Version == ^uint64(0) {
				return in, invalid
			}
			if _, err := identity.ParseSubjectID(strings.TrimPrefix(request.Management.ClientID, oauth.ManagedClientPrefix)); err != nil {
				return in, invalid
			}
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
			// Native replacement validation sorts all three sets. Retain the
			// same canonical ordering when comparing its returned projection.
			slices.Sort(request.Redirects)
			slices.Sort(request.Scopes)
			slices.Sort(request.PostLogoutRedirects)
			in.facts, in.execution.Request = facts, request
			return in, nil
		},
		Authenticate: func(r *http.Request, in clientUpdateInput) (clientUpdateInput, error) {
			token, err := session.ParseToken(in.execution.Request.Management.Session.Token())
			if err != nil {
				return clientUpdateInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return clientUpdateInput{}, denied
			}
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return clientUpdateInput{}, identityhttp.ErrUnavailable
			}
			in.execution.Session = observed
			if in.execution.ValidateAt(c.Now()) != nil {
				return clientUpdateInput{}, denied
			}
			bindings, err := observed.Session.Bindings()
			if err != nil || bindings.UserID == "" {
				return clientUpdateInput{}, denied
			}
			in.user = bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in clientUpdateInput) error {
			retry, err := c.AdminRate.AdmitOAuthClientUpdate(r.Context(), in.facts, in.user)
			if err != nil {
				return transport.RateFailure(retry, err)
			}
			if in.execution.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in clientUpdateInput) {
			now := c.Now()
			if in.execution.ValidateAt(now) != nil {
				clientUpdateReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.execution.Session.ValidUntil().Sub(now))
			defer cancel()
			out, err := c.Native.ClientUpdate(ctx, in.execution.Request)
			if in.execution.ValidateAt(c.Now()) != nil && err == nil {
				err = oauth.ErrAccessDenied
			}
			writeClientUpdateResult(w, r.WithContext(ctx), in.execution.Request, out, err)
		},
		Reject: clientUpdateReject,
	})
}

func clientUpdateReject(w http.ResponseWriter, r *http.Request, err error) {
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

func writeClientUpdateResult(w http.ResponseWriter, r *http.Request, request oauth.ClientUpdateRequest, out oauth.ClientUpdateResult, err error) {
	if errors.Is(err, oauth.ErrInvalidScope) && out.Completion.Outcome == identity.CommitOutcomeInvalid {
		clientUpdateReject(w, r, err)
		return
	}
	completion, ok := acknowledgeConsentMutation(w, r, out.Completion.Outcome == identity.CommitOutcomeCommitted, out.Completion, err)
	if !ok {
		return
	}
	client, err := clientReadProjection(out.Client, request.Management.Owner)
	metadataMatches := out.Client.ID == request.Management.ClientID && out.Client.Version == request.Management.Version+1 && out.Client.Public == request.Management.Public &&
		slices.Equal(out.Client.Redirects, request.Redirects) && slices.Equal(out.Client.Scopes, request.Scopes) && slices.Equal(out.Client.PostLogoutRedirects, request.PostLogoutRedirects)
	// Native ClientUpdate preserves existing device capability and registered
	// subject policy under AllowsMetadataReplacement. They are safe metadata,
	// not client-requested profile changes or HTTP issuance selections.
	if err != nil || !metadataMatches || out.Client.Workload != nil {
		clientUpdateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return
	}
	if r.Context().Err() != nil {
		clientUpdateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
		return
	}
	body, err := json.Marshal(struct {
		Client     clientReadItem          `json:"client"`
		Completion consentDeleteCompletion `json:"completion"`
	}{Client: client, Completion: completion})
	if err != nil || len(body) > clientReadResponseBytes {
		clientUpdateReject(w, r, transport.Failure{Status: 503, Code: "unknown_completion"})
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
