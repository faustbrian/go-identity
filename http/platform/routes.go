package platformhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// route is one platform catalog operation: its path, whether it is keyed,
// its closed body fields, how a decoded body becomes a Request and how the
// owner runs it.
type route struct {
	operation string
	path      string
	keyed     bool
	fields    []string
	build     func(fields map[string]json.RawMessage, key authorization.IdempotencyKey) (Request, error)
	run       func(context.Context, Owner, Request, session.PlatformAdminAdmission) (any, error)
}

func platformRoutes() []route {
	return []route{
		{operation: statementCreateOperation, path: "/v1/platform/permission-statement/create", keyed: true, fields: []string{"statement"},
			build: func(f map[string]json.RawMessage, key authorization.IdempotencyKey) (Request, error) {
				s, err := decodeStatement(f["statement"])
				return StatementCreate{IdempotencyKey: key, Statement: s}, err
			},
			run: func(ctx context.Context, o Owner, r Request, a session.PlatformAdminAdmission) (any, error) {
				out, err := o.CreateStatement(ctx, r.(StatementCreate), a)
				return statementBody(out, false), err
			}},
		{operation: statementUpdateOperation, path: "/v1/platform/permission-statement/update", keyed: true, fields: []string{"statement_id", "expected_version", "statement"},
			build: func(f map[string]json.RawMessage, key authorization.IdempotencyKey) (Request, error) {
				var id string
				var expected uint64
				if json.Unmarshal(f["statement_id"], &id) != nil || json.Unmarshal(f["expected_version"], &expected) != nil {
					return nil, identityhttp.ErrInvalidInput
				}
				s, err := decodeStatement(f["statement"])
				return StatementUpdate{IdempotencyKey: key, StatementID: authorization.StatementID(id), ExpectedVersion: expected, Replacement: s}, err
			},
			run: func(ctx context.Context, o Owner, r Request, a session.PlatformAdminAdmission) (any, error) {
				out, err := o.UpdateStatement(ctx, r.(StatementUpdate), a)
				return statementBody(out, true), err
			}},
		{operation: statementDeleteOperation, path: "/v1/platform/permission-statement/delete", fields: []string{"statement_id", "expected_version", "detach_from_roles"},
			build: func(f map[string]json.RawMessage, _ authorization.IdempotencyKey) (Request, error) {
				var id string
				var expected uint64
				var detach bool
				if json.Unmarshal(f["statement_id"], &id) != nil || json.Unmarshal(f["expected_version"], &expected) != nil || json.Unmarshal(f["detach_from_roles"], &detach) != nil {
					return nil, identityhttp.ErrInvalidInput
				}
				return StatementDelete{StatementID: authorization.StatementID(id), ExpectedVersion: expected, DetachFromRoles: detach}, nil
			},
			run: func(ctx context.Context, o Owner, r Request, a session.PlatformAdminAdmission) (any, error) {
				out, err := o.DeleteStatement(ctx, r.(StatementDelete), a)
				return deletionBody(out), err
			}},
		{operation: roleCreateOperation, path: "/v1/platform/role/create", keyed: true, fields: []string{"role_id", "name", "statement_ids"},
			build: func(f map[string]json.RawMessage, key authorization.IdempotencyKey) (Request, error) {
				var id, name string
				var ids []authorization.StatementID
				if json.Unmarshal(f["role_id"], &id) != nil || json.Unmarshal(f["name"], &name) != nil || json.Unmarshal(f["statement_ids"], &ids) != nil || ids == nil {
					return nil, identityhttp.ErrInvalidInput
				}
				ids, err := canonicalStatementIDs(ids)
				if err != nil {
					return nil, err
				}
				return RoleCreate{IdempotencyKey: key, RoleID: authorization.RoleID(id), Name: name, StatementIDs: ids}, nil
			},
			run: func(ctx context.Context, o Owner, r Request, a session.PlatformAdminAdmission) (any, error) {
				out, err := o.CreateRole(ctx, r.(RoleCreate), a)
				return roleBody(out), err
			}},
		{operation: roleUpdateOperation, path: "/v1/platform/role/update", keyed: true, fields: []string{"role_id", "expected_version", "name", "statement_ids"},
			build: func(f map[string]json.RawMessage, key authorization.IdempotencyKey) (Request, error) {
				var id, name string
				var expected uint64
				var ids []authorization.StatementID
				if json.Unmarshal(f["role_id"], &id) != nil || json.Unmarshal(f["expected_version"], &expected) != nil || json.Unmarshal(f["name"], &name) != nil || json.Unmarshal(f["statement_ids"], &ids) != nil || ids == nil {
					return nil, identityhttp.ErrInvalidInput
				}
				ids, err := canonicalStatementIDs(ids)
				if err != nil {
					return nil, err
				}
				return RoleUpdate{IdempotencyKey: key, RoleID: authorization.RoleID(id), ExpectedVersion: expected, Name: name, StatementIDs: ids}, nil
			},
			run: func(ctx context.Context, o Owner, r Request, a session.PlatformAdminAdmission) (any, error) {
				out, err := o.UpdateRole(ctx, r.(RoleUpdate), a)
				return roleBody(out), err
			}},
		{operation: roleDeleteOperation, path: "/v1/platform/role/delete", fields: []string{"role_id", "expected_version", "replacement_role_id"},
			build: func(f map[string]json.RawMessage, _ authorization.IdempotencyKey) (Request, error) {
				var id, replacement string
				var expected uint64
				if json.Unmarshal(f["role_id"], &id) != nil || json.Unmarshal(f["expected_version"], &expected) != nil || json.Unmarshal(f["replacement_role_id"], &replacement) != nil {
					return nil, identityhttp.ErrInvalidInput
				}
				return RoleDelete{RoleID: authorization.RoleID(id), ExpectedVersion: expected, Replacement: authorization.RoleID(replacement)}, nil
			},
			run: func(ctx context.Context, o Owner, r Request, a session.PlatformAdminAdmission) (any, error) {
				out, err := o.DeleteRole(ctx, r.(RoleDelete), a)
				return deletionBody(out), err
			}},
	}
}

// withActor returns r with the authenticated actor set.
func withActor(r Request, actor authorization.Subject) Request {
	switch v := r.(type) {
	case StatementCreate:
		v.Actor = actor
		return v
	case StatementUpdate:
		v.Actor = actor
		return v
	case StatementDelete:
		v.Actor = actor
		return v
	case RoleCreate:
		v.Actor = actor
		return v
	case RoleUpdate:
		v.Actor = actor
		return v
	case RoleDelete:
		v.Actor = actor
		return v
	}
	return nil
}

type platformState struct {
	tenant     identity.TenantID
	facts      identityhttp.NetworkFacts
	credential session.Credential
	csrf       session.CSRFToken
	request    Request
	admission  session.PlatformAdminAdmission
	actor      identity.UserID
}

type requestFailure struct {
	status int
	code   string
	retry  time.Duration
	// field names the request member at fault, when one is known.
	field string
}

func (f requestFailure) Error() string { return f.code }

func operationDescriptor(c Config, rt route, includeScheme bool) (identityhttp.OperationDescriptor, error) {
	var none identityhttp.OperationDescriptor
	h, err := newHandler(c, rt)
	if err != nil {
		return none, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: rt.operation, Handler: h,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: c.FreshAdminMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: maximumResponseBytes,
	})
	if err != nil {
		return none, err
	}
	if op.Wire, err = routeWire(c.Cookie, rt, includeScheme); err != nil {
		return none, err
	}
	return op, nil
}

func newHandler(c Config, rt route) (http.Handler, error) {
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
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[platformState]{MaximumDuration: c.MaximumDuration, Reject: reject,
		Decode: func(r *http.Request) (platformState, error) {
			return decode(r, c, rt, cookie.Name, network, decoder, origin, csrf)
		},
		Authenticate: func(r *http.Request, s platformState) (platformState, error) {
			got, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.tenant, Credential: s.credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !got.Authenticated {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			binding, err := got.Session.Bindings()
			if err != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.request = withActor(s.request, authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(binding.UserID)})
			intent, err := RequestIntent(s.tenant, s.request)
			if err != nil {
				return s, requestFailure{status: 400, code: "invalid_request"}
			}
			admission, err := c.Sessions.PreparePlatformAdmin(got, c.ControlPlaneTenantID, intent, s.csrf, c.CSRFKey, c.FreshAdminMaximumAge)
			if err != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			if _, actor, ok := admission.Actor(); !ok || actor != binding.UserID {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.admission, s.actor = admission, binding.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s platformState) error {
			retry, err := c.AdminRate.AdmitAuthorizationAdministration(r.Context(), s.facts, rt.operation, s.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
				return requestFailure{status: 429, code: "rate_limited", retry: retry}
			}
			if err != nil || r.Context().Err() != nil || s.admission.Validate(c.Sessions, c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s platformState) {
			body, err := rt.run(r.Context(), c.Owner, s.request, s.admission)
			if err != nil {
				writeFailure(w, err, body)
				return
			}
			if body == nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			writeJSON(w, http.StatusOK, body)
		},
	})
}

// decode refuses anything but the exact control-plane HTTPS POST with the
// configured session cookie, the closed JSON body, the X-CSRF-Token and, for
// a keyed route, exactly one Idempotency-Key (forbidden on a delete).
func decode(r *http.Request, c Config, rt route, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origin *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder) (platformState, error) {
	var zero platformState
	if r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != rt.path || r.URL.RawPath != "" {
		return zero, requestFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, requestFailure{status: 405, code: "method_not_allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	var key authorization.IdempotencyKey
	if rt.keyed {
		if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired); err != nil {
			return zero, identityhttp.ErrInvalidInput
		}
		parsed, err := authorization.NewIdempotencyKey([]byte(r.Header.Get("Idempotency-Key")))
		if err != nil {
			return zero, identityhttp.ErrInvalidInput
		}
		key = parsed
	} else if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil {
		if errors.As(err, new(identityhttp.DecodeError)) {
			return zero, requestFailure{status: 421, code: "misdirected_request"}
		}
		return zero, identityhttp.ErrUnavailable
	}
	// Platform administration answers only on the control-plane tenant.
	if facts.Realm() != identityhttp.RealmTenant || facts.TenantID() != c.ControlPlaneTenantID {
		return zero, requestFailure{status: 421, code: "misdirected_request"}
	}
	if facts.Scheme() != "https" {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, err := origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return zero, err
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
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(fields) != len(rt.fields) {
		return zero, identityhttp.ErrInvalidInput
	}
	for _, name := range rt.fields {
		if raw, ok := fields[name]; !ok || string(raw) == "null" {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	request, err := rt.build(fields, key)
	var specific requestFailure
	if errors.As(err, &specific) {
		return zero, specific
	}
	if err != nil || request == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	csrfToken, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, err
	}
	return platformState{tenant: facts.TenantID(), facts: facts, credential: credential, csrf: csrfToken, request: request}, nil
}

func reject(w http.ResponseWriter, _ *http.Request, err error) {
	var origin identityhttp.OriginError
	var csrf identityhttp.CSRFError
	if errors.As(err, &origin) || errors.As(err, &csrf) {
		err = requestFailure{status: 403, code: "forbidden"}
	}
	if errors.As(err, new(identityhttp.DecodeError)) {
		err = requestFailure{status: 400, code: "invalid_request"}
	}
	f := requestFailure{status: 503, code: "unavailable"}
	if errors.Is(err, identityhttp.ErrInvalidInput) {
		f = requestFailure{status: 400, code: "invalid_request"}
	}
	var specific requestFailure
	if errors.As(err, &specific) {
		f = specific
	}
	if f.retry > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((f.retry+time.Second-1)/time.Second), 10))
	}
	if f.status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
	}
	body := map[string]string{"error": f.code}
	if f.field != "" {
		body["field"] = f.field
	}
	writeJSON(w, f.status, body)
}

// writeFailure maps the owner's error. A delete step that stopped keeps its
// progress beside the error, so the caller sees what was rewritten.
func writeFailure(w http.ResponseWriter, err error, body any) {
	var unknown identity.UnknownCommitError
	if errors.As(err, &unknown) {
		writeJSON(w, http.StatusAccepted, map[string]string{"commit_outcome": "unknown", "command_id": string(unknown.CommandID)})
		return
	}
	status, code := http.StatusServiceUnavailable, "unavailable"
	switch {
	case errors.As(err, new(identity.InvalidInputError)):
		status, code = http.StatusBadRequest, "invalid_request"
	case errors.Is(err, ErrSessionRefused) || errors.As(err, new(identity.ForbiddenError)):
		status, code = http.StatusForbidden, "forbidden"
	case errors.Is(err, ErrCatalogMoved):
		status, code = http.StatusConflict, "catalog_moved"
	case errors.Is(err, ErrActorMoved):
		status, code = http.StatusConflict, "actor_moved"
	case errors.As(err, new(identity.ConflictError)):
		status, code = http.StatusConflict, "conflict"
	case errors.Is(err, ErrConfiguration):
		code = "configuration_error"
	}
	out := map[string]any{"error": code}
	if progress, ok := body.(deletionWire); ok && progress.Phase != "" {
		out["progress"] = progress
	}
	writeJSON(w, status, out)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	wire, err := json.Marshal(value)
	if err != nil || len(wire) > maximumResponseBytes {
		wire, status = []byte(`{"error":"unavailable"}`), http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(append(wire, '\n'))
}

type versionedStatementWire struct {
	StatementID string `json:"statement_id"`
	Version     uint64 `json:"version"`
	statementWire
}

type statementResultWire struct {
	Statement     versionedStatementWire `json:"statement"`
	AffectedRoles []string               `json:"affected_roles,omitempty"`
	PolicyVersion uint64                 `json:"policy_version"`
}

func statementBody(out StatementResult, update bool) any {
	if out.PolicyVersion == 0 {
		return nil
	}
	body := statementResultWire{Statement: versionedStatementWire{StatementID: string(out.Statement.StatementID), Version: out.Statement.Version, statementWire: encodeStatement(out.Statement.Statement)}, PolicyVersion: uint64(out.PolicyVersion)}
	if update {
		body.AffectedRoles = roleStrings(out.AffectedRoles)
	}
	return body
}

type roleImpactWire struct {
	AddedStatements      []string `json:"added_statement_ids"`
	RemovedStatements    []string `json:"removed_statement_ids"`
	Assignments          int      `json:"assignments"`
	AssignmentsTruncated bool     `json:"assignments_truncated"`
}

type roleWire struct {
	RoleID       string   `json:"role_id"`
	Name         string   `json:"name"`
	StatementIDs []string `json:"statement_ids"`
	Version      uint64   `json:"version"`
}

type roleResultWire struct {
	Role          roleWire        `json:"role"`
	Impact        *roleImpactWire `json:"impact,omitempty"`
	PolicyVersion uint64          `json:"policy_version"`
}

func roleBody(out RoleResult) any {
	if out.PolicyVersion == 0 {
		return nil
	}
	body := roleResultWire{Role: roleWire{RoleID: string(out.Role.RoleID), Name: out.Role.Name, StatementIDs: statementStrings(out.Role.StatementIDs), Version: out.Role.Version}, PolicyVersion: uint64(out.PolicyVersion)}
	if out.Impact != nil {
		body.Impact = &roleImpactWire{AddedStatements: statementStrings(out.Impact.AddedStatements), RemovedStatements: statementStrings(out.Impact.RemovedStatements), Assignments: out.Impact.Assignments, AssignmentsTruncated: out.Impact.AssignmentsTruncated}
	}
	return body
}

type deletionWire struct {
	Phase            string   `json:"phase"`
	Holders          int      `json:"holders"`
	HoldersTruncated bool     `json:"holders_truncated"`
	Rewritten        int      `json:"rewritten"`
	BlockedTenants   int      `json:"blocked_tenants"`
	DrainBlock       string   `json:"drain_block"`
	DetachedRoles    []string `json:"detached_roles"`
	PolicyVersion    uint64   `json:"policy_version"`
}

func deletionBody(out DeletionResult) any {
	switch out.Phase {
	case "retiring", "draining", "deleted":
	default:
		// A step always reports its phase; anything else is not a result.
		return nil
	}
	block := out.DrainBlock
	if block == "" {
		block = "none"
	}
	return deletionWire{Phase: out.Phase, Holders: out.Holders, HoldersTruncated: out.HoldersTruncated, Rewritten: out.Rewritten, BlockedTenants: out.BlockedTenants, DrainBlock: block, DetachedRoles: roleStrings(out.DetachedRoles), PolicyVersion: uint64(out.PolicyVersion)}
}

func roleStrings(ids []authorization.RoleID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

func statementStrings(ids []authorization.StatementID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

// ErrDuplicateStatementIDs refuses a role request that names one statement
// more than once. The response is 400 {"error":"invalid_request",
// "field":"statement_ids"}.
var ErrDuplicateStatementIDs error = requestFailure{status: http.StatusBadRequest, code: "invalid_request", field: "statement_ids"}

// canonicalStatementIDs sorts a role request's statement IDs bytewise, the
// order the domain stores, so a client may send them in any order. A repeated
// ID is refused rather than silently collapsed.
func canonicalStatementIDs(ids []authorization.StatementID) ([]authorization.StatementID, error) {
	sorted := slices.Clone(ids)
	slices.Sort(sorted)
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return nil, ErrDuplicateStatementIDs
		}
	}
	return sorted, nil
}
