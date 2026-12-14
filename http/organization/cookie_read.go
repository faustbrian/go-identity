package organizationhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

type cookieReadRequest struct {
	TenantID            identity.TenantID
	Credential          session.Credential
	OrganizationID      organization.ID
	CorrelationID       string
	Cursor              identity.UserID
	TeamCursor          string
	OrganizationsCursor organization.OrganizationCursor
	Limit               uint32
}

type cookieReadConfig struct {
	Network           identityhttp.NetworkConfig
	Sessions          *session.SessionService
	SafeRate          *identityhttp.SafeRateLimiter
	Cookie            session.CookiePolicy
	Now               func() time.Time
	MaximumDuration   time.Duration
	authenticate      func(session.Session) bool
	read              func(context.Context, cookieReadRequest, organization.Operation) (organization.View, error)
	listOrganizations func(context.Context, cookieReadRequest) (organization.ListOrganizationsResult, error)
	scheme, profile   string
}

func newCookieReadFeature(c cookieReadConfig, get, memberList bool, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if !get && !memberList {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var selectedOperations []organization.Operation
	for _, selected := range []struct {
		op organization.Operation
		on bool
	}{{organization.Get, get}, {organization.ListMembers, memberList}} {
		if !selected.on {
			continue
		}
		selectedOperations = append(selectedOperations, selected.op)
	}
	return newCookieReadOperations(c, selectedOperations, m)
}

func newCookieReadOperations(c cookieReadConfig, selected []organization.Operation, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	var operations []identityhttp.OperationDescriptor
	for _, operation := range selected {
		h, err := newCookieReadHandler(c, operation, m)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "organization", OperationID: string(operation), Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: maximumResponseBytes})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		switch operation {
		case organization.ListOrganizations:
			switch c.scheme {
			case "OrganizationMFAPasswordCookie":
				op.Wire = mfaSelfListWire(c.Cookie, len(operations) == 0)
			case "OrganizationPasskeyCookie":
				op.Wire = passkeySelfListWire(c.Cookie, len(operations) == 0)
			case "OrganizationOAuthCookie":
				op.Wire = oauthSelfListWire(c.Cookie, len(operations) == 0)
			default:
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
		case organization.ListMyTeams:
			if c.scheme != "OrganizationMFAPasswordCookie" {
				return identityhttp.Feature{}, identityhttp.ErrInvalidInput
			}
			op.Wire = mfaTeamListWire(c.Cookie, len(operations) == 0)
		default:
			op.Wire = cookieReadWire(operation, c.Cookie, len(operations) == 0, c.scheme, c.profile)
		}
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "organization", Operations: operations})
}

type cookieReadState struct {
	request  cookieReadRequest
	facts    identityhttp.NetworkFacts
	original session.GetResult
	actor    identity.UserID
}

func newCookieReadHandler(c cookieReadConfig, op organization.Operation, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || c.authenticate == nil || !c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	if op == organization.ListOrganizations && c.listOrganizations == nil || op != organization.ListOrganizations && c.read == nil {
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
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[cookieReadState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (cookieReadState, error) {
			return decodeCookieRead(r, op, cookie.Name, network, decoder)
		},
		Authenticate: func(r *http.Request, s cookieReadState) (cookieReadState, error) {
			got, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.request.TenantID, Credential: s.request.Credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if got.ValidateAt(c.Now()) != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			spec, err := got.Session.Bindings()
			if err != nil || spec.TenantID != s.request.TenantID || !c.authenticate(got.Session) {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.original, s.actor = got, spec.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s cookieReadState) error {
			admitted, err := c.SafeRate.Admit(r.Context(), s.facts, string(op), s.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return requestFailure{status: 429, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed || r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s cookieReadState) {
			if r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			// Reuse the existing closed read projection without constructing a
			// bearer. These selectors bind output only; native authority is above.
			projection := &requestInput{op: op, auth: organization.Authentication{TenantID: s.request.TenantID}, org: s.request.OrganizationID, actor: s.actor, cursor: s.request.Cursor, teamCursor: s.request.TeamCursor, limit: s.request.Limit}
			var response any
			var err error
			if op == organization.ListOrganizations {
				var page organization.ListOrganizationsResult
				page, err = c.listOrganizations(r.Context(), s.request)
				if err == nil {
					response, err = organizationListResponse(projection, page)
				}
			} else {
				var view organization.View
				view, err = c.read(r.Context(), s.request, op)
				if err == nil {
					if op == organization.ListMyTeams {
						response, err = teamListResponse(projection, view)
					} else {
						response, err = readResponse(projection, view)
					}
				}
			}
			if err != nil {
				status, code := domainFailure(err)
				reject(w, r, requestFailure{status: status, code: code})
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

func decodeCookieRead(r *http.Request, op organization.Operation, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (cookieReadState, error) {
	var zero cookieReadState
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
	input := cookieReadRequest{CorrelationID: string(op)}
	switch op {
	case organization.ListOrganizations:
		input.Limit, input.OrganizationsCursor, err = decodeOrganizationListQuery(query)
		if err != nil {
			return zero, err
		}
	case organization.ListMyTeams:
		team := requestInput{op: op}
		if err := decodeTeamQuery(&team, query); err != nil {
			return zero, err
		}
		input.OrganizationID, input.Limit, input.TeamCursor = team.org, team.limit, team.teamCursor
	default:
		for name := range query {
			if name != "organizationID" && (op != organization.ListMembers || name != "cursor" && name != "limit") {
				return zero, identityhttp.ErrInvalidInput
			}
		}
		input.OrganizationID = organization.ID(query.Get("organizationID"))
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
	return cookieReadState{request: input, facts: facts}, nil
}

func (cookieReadState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.cookieReadState(redacted)"))
}
func (cookieReadState) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (cookieReadState) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
