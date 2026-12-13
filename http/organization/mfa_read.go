package organizationhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// MFAPasswordReadService owns current completed password/MFA cookie validation,
// organization membership and exact Get/ListMembers authorization. Implementations
// must use the genuine selected native session owner, honor ctx and support
// concurrent requests. Historical session metadata is not authority. There is
// no mutation, active-selection, refresh or bearer-conversion port.
type MFAPasswordReadService interface {
	Get(context.Context, organization.MFAPasswordReadRequest) (organization.View, error)
	ListMembers(context.Context, organization.MFAPasswordReadRequest) (organization.View, error)
}

// MFAPasswordReadConfig borrows concurrency-safe native owners for their lifetime.
// Sessions supplies current actor custody for shared SafeRate admission; Reader
// retains final native session/factor/membership/policy authority. Cookie selects
// the sole secure session credential. Now is trusted and prompt. MaximumDuration
// is 1ms..30s; earlier caller deadlines and original session validity always win.
// Construction performs no IO, and this read-only profile never refreshes state.
type MFAPasswordReadConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Reader          MFAPasswordReadService
	SafeRate        *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	Now             func() time.Time
	MaximumDuration time.Duration
}

// MFAPasswordReadFeatureConfig selects existing Get and member-list routes with
// exclusive completed-password/MFA cookie transport. An empty selection is invalid.
// Omission exposes no routes or metadata. It cannot coexist with another selected
// credential profile for the same operation; ordinary composition rejects collisions.
type MFAPasswordReadFeatureConfig struct {
	Config          MFAPasswordReadConfig
	Get, MemberList bool
}

// NewMFAPasswordReadFeature constructs only the explicitly selected safe reads.
// Legacy bearer features and active-organization selection remain unchanged.
func NewMFAPasswordReadFeature(c MFAPasswordReadFeatureConfig) (identityhttp.Feature, error) {
	return NewMFAPasswordReadFeatureWithMiddleware(c, nil)
}

// NewMFAPasswordReadFeatureWithMiddleware retains actual synchronous decode,
// current authentication, shared safe admission and native read phases. Middleware
// cannot replace private frozen credentials, tenant or target selectors.
func NewMFAPasswordReadFeatureWithMiddleware(c MFAPasswordReadFeatureConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if !c.Get && !c.MemberList {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var operations []identityhttp.OperationDescriptor
	for _, selected := range []struct {
		op organization.Operation
		on bool
	}{{organization.Get, c.Get}, {organization.ListMembers, c.MemberList}} {
		if !selected.on {
			continue
		}
		h, err := newMFAPasswordReadHandler(c.Config, selected.op, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "organization", OperationID: string(selected.op), Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: maximumResponseBytes})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = mfaPasswordReadWire(selected.op, c.Config.Cookie, len(operations) == 0)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "organization", Operations: operations})
}

type mfaPasswordReadState struct {
	request  organization.MFAPasswordReadRequest
	facts    identityhttp.NetworkFacts
	original session.GetResult
	actor    identity.UserID
}

func newMFAPasswordReadHandler(c MFAPasswordReadConfig, op organization.Operation, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || nilService(c.Reader) || !c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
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
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[mfaPasswordReadState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (mfaPasswordReadState, error) {
			return decodeMFAPasswordRead(r, op, cookie.Name, network, decoder)
		},
		Authenticate: func(r *http.Request, s mfaPasswordReadState) (mfaPasswordReadState, error) {
			got, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.request.TenantID, Credential: s.request.Credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if got.ValidateAt(c.Now()) != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			spec, err := got.Session.Bindings()
			if err != nil || spec.TenantID != s.request.TenantID || spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "password" {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			vector, err := spec.Authority.Bindings()
			if err != nil || !vector.Factor.Present || vector.Organization.Present || vector.Passkey.Present {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			if _, err := got.Session.MFAAuthentication().Bindings(); err != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.original, s.actor = got, spec.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s mfaPasswordReadState) error {
			admitted, err := c.SafeRate.Admit(r.Context(), s.facts, string(op), s.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return requestFailure{status: 429, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed || r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s mfaPasswordReadState) {
			if r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			var view organization.View
			var err error
			if op == organization.Get {
				view, err = c.Reader.Get(r.Context(), s.request)
			} else {
				view, err = c.Reader.ListMembers(r.Context(), s.request)
			}
			if err != nil {
				status, code := domainFailure(err)
				reject(w, r, requestFailure{status: status, code: code})
				return
			}
			// Reuse the existing closed read projection without constructing a
			// bearer. These selectors bind output only; native authority is above.
			projection := &requestInput{op: op, auth: organization.Authentication{TenantID: s.request.TenantID}, org: s.request.OrganizationID, actor: s.actor, cursor: s.request.Cursor, limit: s.request.Limit}
			response, err := readResponse(projection, view)
			if err != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			body, err := json.Marshal(response)
			if err != nil || len(body) > maximumResponseBytes || r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(append(body, '\n'))
		},
	})
	if err != nil {
		return nil, err
	}
	return &protectedPipeline{pipeline: h}, nil
}

func decodeMFAPasswordRead(r *http.Request, op organization.Operation, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (mfaPasswordReadState, error) {
	var zero mfaPasswordReadState
	path, method := operationPath(op)
	if r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != path || r.URL.RawPath != "" || r.URL.EscapedPath() != path {
		return zero, requestFailure{status: 404, code: "not_found"}
	}
	if r.Method != method {
		return zero, requestFailure{status: 405, code: "method_not_allowed", allow: method}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Body != nil && r.Body != http.NoBody || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	query, err := decoder.Query(r)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	for name := range query {
		if name != "organizationID" && (op != organization.ListMembers || name != "cursor" && name != "limit") {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	input := organization.MFAPasswordReadRequest{OrganizationID: organization.ID(query.Get("organizationID")), CorrelationID: string(op)}
	if !boundedID(string(input.OrganizationID)) {
		return zero, identityhttp.ErrInvalidInput
	}
	if op == organization.ListMembers {
		input.Limit = 100
		if values, present := query["limit"]; present {
			n, err := strconv.ParseUint(values[0], 10, 32)
			if err != nil || n < 1 || n > 100 || strconv.FormatUint(n, 10) != values[0] {
				return zero, identityhttp.ErrInvalidInput
			}
			input.Limit = uint32(n)
		}
		if _, present := query["cursor"]; present {
			input.Cursor = identity.UserID(query.Get("cursor"))
			if !boundedID(string(input.Cursor)) {
				return zero, identityhttp.ErrInvalidInput
			}
		}
	}
	facts, err := network.Resolve(r)
	if err != nil {
		return zero, networkFailure(err)
	}
	if facts.Realm() != identityhttp.RealmTenant {
		return zero, requestFailure{status: 421, code: "misdirected_request"}
	}
	if facts.Scheme() != "https" {
		return zero, identityhttp.ErrInvalidInput
	}
	bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !present {
		return zero, requestFailure{status: 403, code: "forbidden"}
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	input.Credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	input.TenantID = facts.TenantID()
	return mfaPasswordReadState{request: input, facts: facts}, nil
}

// Format redacts borrowed native owners and cookie policy.
func (MFAPasswordReadConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.MFAPasswordReadConfig(redacted)"))
}

// MarshalJSON denies implicit runtime export.
func (MFAPasswordReadConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime export.
func (MFAPasswordReadConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// LogValue redacts borrowed native owners.
func (MFAPasswordReadConfig) LogValue() slog.Value {
	return slog.StringValue("organizationhttp.MFAPasswordReadConfig(redacted)")
}

func (mfaPasswordReadState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.mfaPasswordReadState(redacted)"))
}
func (mfaPasswordReadState) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (mfaPasswordReadState) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
