package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/json"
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

const (
	clientGetOperation  = "identity.oauth-server.client-get"
	clientListOperation = "identity.oauth-server.client-list"
	// Native ClientReadRequest bounds pages to 100; RedirectPolicy bounds each
	// registration's two redirect sets to 16 URIs of at most 2048 bytes each.
	clientReadResponseBytes = 16 << 20
)

// ClientMetadataReader is the native Service's private management read port.
// Implementations retain original session, current platform-management policy,
// registered owner/tenant, client status and sealed cursor authority. A trusted
// protocol registry is not a management reader and must not implement this port
// by bypassing those native checks. Methods must support concurrent bounded use.
type ClientMetadataReader interface {
	ClientGet(context.Context, oauth.ClientReadRequest) (oauth.ClientGetResult, error)
	ClientList(context.Context, oauth.ClientReadRequest) (oauth.ClientListResult, error)
}

// ClientReadConfig explicitly selects private managed-client GET/LIST for one
// issuer's exact configured platform Owner and TenantID. Native and Sessions
// must use the same primary session authority. Sessions authenticates the user
// for safe rate admission; Native independently checks current management
// permission and the original cookie, without requiring mutation freshness.
// Borrowed owners and Now must be concurrency-safe and outlive the handlers.
// MaximumDuration is 1ms..30s; an earlier request/session deadline always wins.
type ClientReadConfig struct {
	Native          ClientMetadataReader
	Owner           oauth.Owner
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	SafeRate        *identityhttp.SafeRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ClientReadConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ClientReadConfig(redacted)"))
}
func (ClientReadConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ClientReadConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewClientReadOperations returns only the two canonical private safe reads.
// Append them to the issuer's single oauth-server contribution. This selects
// neither public metadata nor mutations, secret custody, discovery or grants.
// Construction performs no IO, starts no goroutines and owns no resources.
func NewClientReadOperations(c ClientReadConfig) ([]identityhttp.OperationDescriptor, error) {
	native := reflect.ValueOf(c.Native)
	owner, ownerErr := oauth.NewPlatformOwner(c.Owner.PlatformID())
	if !native.IsValid() || native.Kind() == reflect.Pointer && native.IsNil() || ownerErr != nil || owner != c.Owner ||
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
	operations := make([]identityhttp.OperationDescriptor, 0, 2)
	for _, route := range []struct{ id, path string }{
		{clientGetOperation, "/v1/oauth-server/client-get"},
		{clientListOperation, "/v1/oauth-server/client-list"},
	} {
		handler, err := newClientReadHandler(c, route.id, route.path, cookie.Name, network, decoder)
		if err != nil {
			return nil, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "oauth-server", OperationID: route.id, Handler: handler,
			CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: clientReadResponseBytes,
		})
		if err != nil {
			return nil, err
		}
		op.Wire = clientReadWire(route.id, cookie.Name)
		operations = append(operations, op)
	}
	return operations, nil
}

type clientReadInput struct {
	facts   identityhttp.NetworkFacts
	request oauth.ClientReadRequest
	owner   session.GetResult
	user    identity.UserID
}

func (clientReadInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.clientReadInput(redacted)"))
}
func (clientReadInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (clientReadInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func newClientReadHandler(c ClientReadConfig, operation, path, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (http.Handler, error) {
	invalid := transport.Failure{Status: 400, Code: "invalid_request"}
	denied := transport.Failure{Status: 403, Code: "authorization_denied"}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[clientReadInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (clientReadInput, error) {
			var in clientReadInput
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
			spec, err := clientReadQuery(operation, query)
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
			spec.Owner, spec.TenantID, spec.Session = c.Owner, facts.TenantID(), bearer
			spec, err = oauth.ValidateClientReadRequest(spec, operation == clientListOperation, oauth.ManagedClientPolicy{Owner: c.Owner, TenantID: c.TenantID})
			if err != nil {
				return in, invalid
			}
			return clientReadInput{facts: facts, request: spec}, nil
		},
		Authenticate: func(r *http.Request, in clientReadInput) (clientReadInput, error) {
			token, err := session.ParseToken(in.request.Session.Token())
			if err != nil {
				return clientReadInput{}, denied
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return clientReadInput{}, denied
			}
			owner, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: in.facts.TenantID(), Credential: credential})
			if err != nil {
				return clientReadInput{}, identityhttp.ErrUnavailable
			}
			if owner.ValidateAt(c.Now()) != nil {
				return clientReadInput{}, denied
			}
			bindings, err := owner.Session.Bindings()
			if err != nil || bindings.TenantID != in.facts.TenantID() || bindings.UserID == "" {
				return clientReadInput{}, denied
			}
			in.owner, in.user = owner, bindings.UserID
			return in, nil
		},
		Admit: func(r *http.Request, in clientReadInput) error {
			observed, err := c.SafeRate.Admit(r.Context(), in.facts, operation, in.user)
			if err != nil || !observed.Allowed {
				return transport.RateFailure(observed.RetryAfter, err)
			}
			if in.owner.ValidateAt(c.Now()) != nil {
				return denied
			}
			return r.Context().Err()
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in clientReadInput) {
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
			result, err := readClientMetadata(ctx, c.Native, operation, in.request)
			if err != nil {
				consentReadReject(w, r, err)
				return
			}
			var body bytes.Buffer
			encoder := json.NewEncoder(&body)
			// These are JSON responses, not HTML. Avoid sixfold escaping of
			// registered URI query separators in a maximum native page.
			encoder.SetEscapeHTML(false)
			if err := encoder.Encode(result); err != nil || body.Len() > clientReadResponseBytes {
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
			_, _ = w.Write(body.Bytes())
		},
		Reject: consentReadReject,
	})
}

func clientReadQuery(operation string, query url.Values) (oauth.ClientReadRequest, error) {
	if operation == clientGetOperation {
		if len(query) != 1 || query.Get("clientID") == "" {
			return oauth.ClientReadRequest{}, oauth.ErrInvalidRequest
		}
		return oauth.ClientReadRequest{ClientID: query.Get("clientID")}, nil
	}
	limit := query.Get("limit")
	n, err := strconv.ParseUint(limit, 10, 16)
	if err != nil || n < 1 || n > 100 || limit != strconv.FormatUint(n, 10) {
		return oauth.ClientReadRequest{}, oauth.ErrInvalidRequest
	}
	cursor, err := oauth.ParseCursor(query.Get("cursor"))
	if err != nil || len(query) != 1 && (len(query) != 2 || cursor.String() == "") {
		return oauth.ClientReadRequest{}, oauth.ErrInvalidRequest
	}
	return oauth.ClientReadRequest{Limit: uint16(n), Cursor: cursor}, nil
}

type clientReadItem struct {
	ID                   string                  `json:"id"`
	Owner                clientReadPlatformOwner `json:"owner"`
	Version              uint64                  `json:"version"`
	Public               bool                    `json:"public"`
	AuthenticationMethod string                  `json:"authenticationMethod"`
	Resource             string                  `json:"resource"`
	DeviceAuthorization  bool                    `json:"deviceAuthorization"`
	HumanCodeExchange    bool                    `json:"humanCodeExchange"`
	APIKeyExchange       bool                    `json:"apiKeyExchange"`
	Redirects            []string                `json:"redirects"`
	Scopes               []string                `json:"scopes"`
	PostLogoutRedirects  []string                `json:"postLogoutRedirects"`
	Workload             *clientReadWorkload     `json:"workload,omitempty"`
	SubjectRegistration  *clientReadSubject      `json:"subjectRegistration,omitempty"`
}
type clientReadPlatformOwner struct {
	PlatformID string `json:"platformID"`
}
type clientReadWorkload struct {
	TenantID         identity.TenantID `json:"tenantID"`
	ID               string            `json:"id"`
	AccessTTLSeconds float64           `json:"accessTTLSeconds"`
}
type clientReadSubject struct {
	SubjectType         string `json:"subjectType"`
	SectorHost          string `json:"sectorHost"`
	SectorIdentifierURI string `json:"sectorIdentifierURI"`
	PolicyID            string `json:"policyID"`
	PolicyVersion       uint64 `json:"policyVersion"`
}

func clientReadProjection(c oauth.Client, owner oauth.Owner) (clientReadItem, error) {
	c, err := oauth.ValidateClient(c)
	if err != nil || c.Owner != owner || !strings.HasPrefix(c.ID, oauth.ManagedClientPrefix) {
		return clientReadItem{}, oauth.ErrUnavailable
	}
	if _, err := identity.ParseSubjectID(strings.TrimPrefix(c.ID, oauth.ManagedClientPrefix)); err != nil {
		return clientReadItem{}, oauth.ErrUnavailable
	}
	item := clientReadItem{ID: c.ID, Owner: clientReadPlatformOwner{PlatformID: c.Owner.PlatformID()}, Version: c.Version,
		Public: c.Public, AuthenticationMethod: c.AuthenticationMethod, Resource: c.Resource,
		DeviceAuthorization: c.DeviceAuthorization, HumanCodeExchange: c.HumanCodeExchange, APIKeyExchange: c.APIKeyExchange,
		Redirects: append([]string{}, c.Redirects...), Scopes: append([]string{}, c.Scopes...), PostLogoutRedirects: append([]string{}, c.PostLogoutRedirects...)}
	if w := c.Workload; w != nil {
		item.Workload = &clientReadWorkload{TenantID: w.TenantID(), ID: w.ID(), AccessTTLSeconds: w.AccessTTL().Seconds()}
	}
	if s := c.SubjectRegistration; s != nil {
		item.SubjectRegistration = &clientReadSubject{SubjectType: s.SubjectType(), SectorHost: s.SectorHost(), SectorIdentifierURI: s.SectorIdentifierURI(), PolicyID: s.PolicyID(), PolicyVersion: s.PolicyVersion()}
	}
	return item, nil
}

func readClientMetadata(ctx context.Context, native ClientMetadataReader, operation string, request oauth.ClientReadRequest) (any, error) {
	if operation == clientGetOperation {
		out, err := native.ClientGet(ctx, request)
		if err != nil {
			return nil, err
		}
		if out.Client.ID != request.ClientID {
			return nil, oauth.ErrUnavailable
		}
		item, err := clientReadProjection(out.Client, request.Owner)
		if err != nil {
			return nil, err
		}
		return struct {
			Client clientReadItem `json:"client"`
		}{Client: item}, nil
	}
	out, err := native.ClientList(ctx, request)
	if err != nil {
		return nil, err
	}
	items, next := out.Page.Items(), out.NextCursor.String()
	if len(items) > int(request.Limit) || len(items) == 0 && next != "" {
		return nil, oauth.ErrUnavailable
	}
	page := make([]clientReadItem, 0, len(items))
	for _, item := range items {
		projection, err := clientReadProjection(item, request.Owner)
		if err != nil {
			return nil, err
		}
		page = append(page, projection)
	}
	return struct {
		Page       []clientReadItem `json:"page"`
		NextCursor string           `json:"nextCursor,omitempty"`
	}{Page: page, NextCursor: next}, nil
}
