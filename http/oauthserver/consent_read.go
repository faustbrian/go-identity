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
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const consentReadResponseBytes = 512 << 10 // 64 native approvals with bounded scope sets.

const (
	consentGetOperation  = "identity.oauth-server.consent-get"
	consentListOperation = "identity.oauth-server.consent-list"
)

// ConsentReader is the original issuer's current own-consent read port.
// Implementations must preserve native session, tenant and approval authority.
type ConsentReader interface {
	ConsentGet(context.Context, oauth.ConsentGetRequest) (oauth.ConsentGetResult, error)
	ConsentList(context.Context, oauth.ConsentListRequest) (oauth.ConsentListResult, error)
}

// ConsentReadConfig selects original-cookie reads for one deployed issuer
// tenant. Native and Sessions must use the same primary session authority.
// Sessions supplies the authenticated subject for rate admission; Native
// independently enforces current own-consent authorization. Owners and the
// trusted clock are borrowed, concurrency-safe and must outlive the handlers.
// MaximumDuration is 1ms..30s and never extends an earlier deadline.
type ConsentReadConfig struct {
	Native          ConsentReader
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	SafeRate        *identityhttp.SafeRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ConsentReadConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ConsentReadConfig(redacted)"))
}

func (ConsentReadConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ConsentReadConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewConsentReadOperations builds only canonical own-consent GET operations.
// Append these descriptors to the issuer's single oauth-server contribution.
// No routes, grants, or discovery are selected automatically. Construction
// performs no IO, starts no goroutines and holds no resources of its own.
func NewConsentReadOperations(c ConsentReadConfig) ([]identityhttp.OperationDescriptor, error) {
	invalid := identityhttp.ErrInvalidInput
	native := reflect.ValueOf(c.Native)
	if !native.IsValid() || (native.Kind() == reflect.Pointer && native.IsNil()) || !c.Sessions.Configured() ||
		!c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, invalid
	}
	if _, err := oauth.NewIssuer(string(c.Origin)); err != nil {
		return nil, invalid
	}
	issuer, err := url.Parse(string(c.Origin))
	if err != nil {
		return nil, invalid
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if c.TenantID == "" || !slices.Contains(c.Network.TenantHosts, identityhttp.TenantHost{Host: host, TenantID: c.TenantID}) {
		return nil, invalid
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil {
		return nil, invalid
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	var result []identityhttp.OperationDescriptor
	for _, route := range []struct{ id, path string }{
		{consentGetOperation, "/v1/oauth-server/consent-get"},
		{consentListOperation, "/v1/oauth-server/consent-list"},
	} {
		h, err := newConsentReadHandler(c, route.id, route.path, cookie.Name, network, decoder)
		if err != nil {
			return nil, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: route.id, Handler: h,
			CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: consentReadResponseBytes,
		})
		if err != nil {
			return nil, err
		}
		op.Wire = consentReadWire(route.id, cookie.Name)
		result = append(result, op)
	}
	return result, nil
}

type consentReadInput struct {
	facts   identityhttp.NetworkFacts
	command oauth.ConsentCommand
	owner   session.GetResult
	user    identity.UserID
}

func (consentReadInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.consentReadInput(redacted)"))
}

func (consentReadInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (consentReadInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newConsentReadHandler(c ConsentReadConfig, operation, path, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[consentReadInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (consentReadInput, error) {
			var in consentReadInput
			if r == nil || r.URL == nil || r.URL.Path != path || r.URL.RawPath != "" {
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
			spec, err := consentReadQuery(operation, query)
			if err != nil {
				return in, invalid
			}
			bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
			if err != nil {
				return in, invalid
			}
			if !present {
				return in, denied
			}
			spec.TenantID, spec.Session = facts.TenantID(), bearer
			command, err := oauth.NewConsentCommand(spec)
			if err != nil {
				return in, invalid
			}
			return consentReadInput{facts: facts, command: command}, nil
		},
		Authenticate: func(r *http.Request, in consentReadInput) (consentReadInput, error) {
			token, err := session.ParseToken(in.command.Input().Session.Token())
			if err != nil {
				return consentReadInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return consentReadInput{}, denied
			}
			owner, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return consentReadInput{}, identityhttp.ErrUnavailable
			}
			if owner.ValidateAt(c.Now()) != nil {
				return consentReadInput{}, denied
			}
			bindings, err := owner.Session.Bindings()
			if err != nil || bindings.TenantID != in.facts.TenantID() || bindings.UserID == "" {
				return consentReadInput{}, denied
			}
			in.owner, in.user = owner, bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in consentReadInput) error {
			observed, err := c.SafeRate.Admit(r.Context(), in.facts, operation, in.user)
			if err != nil || !observed.Allowed {
				return transport.RateFailure(observed.RetryAfter, err)
			}
			if in.owner.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in consentReadInput) {
			now := c.Now()
			if in.owner.ValidateAt(now) != nil {
				consentReadReject(w, r, denied)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), in.owner.ValidUntil().Sub(now))
			defer cancel()
			if ctx.Err() != nil {
				consentReadReject(w, r, denied)
				return
			}
			result, err := readConsent(ctx, c.Native, operation, in.command)
			if err != nil {
				consentReadReject(w, r, err)
				return
			}
			body, err := json.Marshal(result)
			if err != nil || len(body) > consentReadResponseBytes {
				consentReadReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if ctx.Err() != nil || in.owner.ValidateAt(c.Now()) != nil {
				consentReadReject(w, r, denied)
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
		Reject: consentReadReject,
	})
}

func consentReadQuery(operation string, query url.Values) (oauth.ConsentCommandSpec, error) {
	invalid := oauth.ErrInvalidRequest
	if operation == consentGetOperation {
		id := query.Get("consentID")
		if _, err := identity.ParseSubjectID(id); len(query) != 1 || err != nil {
			return oauth.ConsentCommandSpec{}, invalid
		}
		return oauth.ConsentCommandSpec{Operation: oauth.ConsentRead, ID: id}, nil
	}
	limit := query.Get("limit")
	n, err := strconv.ParseUint(limit, 10, 16)
	if err != nil || n < 1 || n > 64 || limit != strconv.FormatUint(n, 10) {
		return oauth.ConsentCommandSpec{}, invalid
	}
	cursor, err := oauth.ParseCursor(query.Get("cursor"))
	if err != nil || len(query) != 1 && (len(query) != 2 || cursor.String() == "") {
		return oauth.ConsentCommandSpec{}, invalid
	}
	return oauth.ConsentCommandSpec{Operation: oauth.ConsentEnumerate, Limit: uint16(n), Cursor: cursor}, nil
}

type consentReadItem struct {
	ID        string    `json:"id"`
	ClientID  string    `json:"clientID"`
	Version   uint64    `json:"version"`
	Scopes    []string  `json:"scopes"`
	GrantedAt time.Time `json:"grantedAt"`
}

func consentReadProjection(c oauth.Consent) consentReadItem {
	return consentReadItem{ID: c.ID(), ClientID: c.ClientID(), Version: c.Version(), Scopes: c.Scopes(), GrantedAt: c.GrantedAt().UTC()}
}

func readConsent(ctx context.Context, native ConsentReader, operation string, command oauth.ConsentCommand) (any, error) {
	if operation == consentGetOperation {
		out, err := native.ConsentGet(ctx, oauth.ConsentGetRequest{Consent: command})
		if err != nil {
			return nil, err
		}
		if out.Consent.ID() != command.Input().ID {
			return nil, oauth.ErrUnavailable
		}
		return struct {
			Consent consentReadItem `json:"consent"`
		}{Consent: consentReadProjection(out.Consent)}, nil
	}
	out, err := native.ConsentList(ctx, oauth.ConsentListRequest{Consent: command})
	if err != nil {
		return nil, err
	}
	items, next := out.Page.Items(), out.NextCursor.String()
	limit := int(command.Input().Limit)
	if len(items) > limit || next != "" && len(items) != limit {
		return nil, oauth.ErrUnavailable
	}
	page := make([]consentReadItem, 0, len(items))
	for _, item := range items {
		page = append(page, consentReadProjection(item))
	}
	return struct {
		Page       []consentReadItem `json:"page"`
		NextCursor string            `json:"nextCursor,omitempty"`
	}{Page: page, NextCursor: next}, nil
}

func consentReadReject(w http.ResponseWriter, r *http.Request, err error) {
	var failure transport.Failure
	if !errors.As(err, &failure) {
		switch {
		case errors.Is(err, oauth.ErrAccessDenied), errors.Is(err, oauth.ErrInvalidClient), errors.Is(err, oauth.ErrInvalidGrant):
			failure = transport.Failure{Status: 403, Code: "authorization_denied"}
		case errors.Is(err, oauth.ErrInvalidRequest):
			failure = transport.Failure{Status: 400, Code: "invalid_request"}
		default:
			failure = transport.Failure{Status: 503, Code: "temporarily_unavailable"}
		}
	}
	if failure.Status == 405 {
		w.Header().Set("Allow", http.MethodGet)
		transport.WriteJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": failure.Code})
		return
	}
	transport.Reject(w, r, failure)
}
