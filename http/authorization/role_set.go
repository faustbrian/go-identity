package authorizationhttp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	roleSetOperation = "identity.admin.user-role-set"
	roleSetPath      = "/v1/admin/user-role-set"
	// roleSetCSRFMaximumAge matches the administrator-write profile: the
	// stored synchronizer cannot predate a TOTP confirmation under fifteen
	// minutes old.
	roleSetCSRFMaximumAge = 15 * time.Minute
)

// adminWriteCSRF is the administrator writes' CSRF policy: exact Origin and
// the stored session synchronizer in X-CSRF-Token, no older than the TOTP
// window, without a Referer fallback.
var adminWriteCSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: roleSetCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny} // #nosec G101 -- TokenHeader is the header name, not a credential

// ErrCatalogRevisionMoved marks a role set refused because the catalog
// revision it was decided at moved. A RoleSetOwner wraps it with the
// owner's Conflict so the route can answer catalog_revision_moved.
var ErrCatalogRevisionMoved = errors.New("authorizationhttp: catalog revision moved")

// RoleSetOwner is the native role set owner for one tenant. It must recheck
// the admission's session and stored synchronizer inside its protected Work
// and compare admission.Intent with RoleSetIntent of the request it executes
// (postgres.AdminRoleService.AdminUserRoleSetWithAdmission with an admit hook
// that runs the session store's CSRF recheck), not only trust this route. It
// must never fall back to a role set without that recheck.
type RoleSetOwner interface {
	AdminUserRoleSetWithAdmission(context.Context, authorization.AdminUserRoleSetRequest, session.AdminRoleSetAdmission) (authorization.AdminUserRoleSetResult, error)
}

// RoleSetOwners resolves the tenant-bound role set owner. It returns an
// error, never a nil owner, for an unknown tenant.
type RoleSetOwners interface {
	RoleSetOwner(identity.TenantID) (RoleSetOwner, error)
}

// AdminRate is the shared rate.admin quota for identity.admin.user-role-set.
// Nil error admits; ErrRateLimited carries 1..60 whole seconds.
type AdminRate interface {
	Configured() bool
	AdmitAuthorizationAdministration(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

type roleSetState struct {
	tenant     identity.TenantID
	facts      identityhttp.NetworkFacts
	credential session.Credential
	csrf       session.CSRFToken
	request    authorization.AdminUserRoleSetRequest
	admission  session.AdminRoleSetAdmission
	actor      identity.UserID
}

// roleSetIntentAuthority is a fixed public HMAC authority for the request key
// digest inside the intent. It only canonicalizes the opaque key; it is not a
// secret and the intent is not proof of anything by itself.
var roleSetIntentAuthority = sha256.Sum256([]byte("identity.admin.user-role-set.intent-key.v1"))

// RoleSetIntent is the digest that binds a session admission to one exact
// role set request: tenant, actor, target kind and ID, both complete sets, the expected
// version and the request key. The route binds the admission to it, and the
// native owner's in-Work recheck compares it with the request it executes.
func RoleSetIntent(tenant identity.TenantID, r authorization.AdminUserRoleSetRequest) ([32]byte, error) {
	if tenant == "" || r.Validate() != nil {
		return [32]byte{}, identityhttp.ErrInvalidInput
	}
	key, err := r.IdempotencyKey.Digest(roleSetIntentAuthority[:])
	if err != nil {
		return [32]byte{}, identityhttp.ErrInvalidInput
	}
	h := sha256.New()
	write := func(part string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(part))))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(part))
	}
	write("identity.admin.user-role-set.intent.v1")
	write(string(tenant))
	write(string(r.Actor.Kind))
	write(string(r.Actor.ID))
	write(string(r.Target.Kind))
	write(string(r.Target.ID))
	write(strconv.Itoa(len(r.RoleIDs)))
	for _, id := range r.RoleIDs {
		write(string(id))
	}
	write(strconv.Itoa(len(r.PermissionIDs)))
	for _, id := range r.PermissionIDs {
		write(string(id))
	}
	write(strconv.FormatUint(r.ExpectedVersion, 10))
	write(string(key[:]))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func roleSetOperationDescriptor(c Config) (identityhttp.OperationDescriptor, error) {
	var none identityhttp.OperationDescriptor
	if missing(c.RoleSetOwners) || missing(c.AdminRate) || !c.AdminRate.Configured() || c.CSRFKey.Version() == 0 || len(c.TrustedOrigins) == 0 {
		return none, identityhttp.ErrInvalidInput
	}
	h, err := newRoleSetHandler(c)
	if err != nil {
		return none, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "authorization", OperationID: roleSetOperation, Handler: h,
		CSRF:                   adminWriteCSRF,
		MaximumSerializedBytes: maximumResponseBytes,
	})
	if err != nil {
		return none, err
	}
	// The cookie scheme is declared once; permission-check declares it when
	// both routes are selected.
	if op.Wire, err = roleSetWire(c.Cookie, !c.PermissionCheck); err != nil {
		return none, err
	}
	return op, nil
}

func newRoleSetHandler(c Config) (http.Handler, error) {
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
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[roleSetState]{MaximumDuration: c.MaximumDuration, Reject: rejectRoleSet,
		Decode: func(r *http.Request) (roleSetState, error) {
			return decodeRoleSet(r, cookie.Name, network, decoder, origin, csrf)
		},
		Authenticate: func(r *http.Request, s roleSetState) (roleSetState, error) {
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
			s.request.Actor = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(binding.UserID)}
			if s.request.Validate() != nil {
				return s, requestFailure{status: 400, code: "invalid_request"}
			}
			intent, err := RoleSetIntent(s.tenant, s.request)
			if err != nil {
				return s, requestFailure{status: 400, code: "invalid_request"}
			}
			admission, err := c.Sessions.PrepareAdminRoleSet(got, s.tenant, intent, s.csrf, c.CSRFKey)
			if err != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			if _, actor, ok := admission.Actor(); !ok || actor != binding.UserID {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.admission, s.actor = admission, binding.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s roleSetState) error {
			retry, err := c.AdminRate.AdmitAuthorizationAdministration(r.Context(), s.facts, roleSetOperation, s.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
				return requestFailure{status: 429, code: "rate_limited", retry: retry}
			}
			if err != nil || r.Context().Err() != nil || s.admission.Validate(c.Sessions, c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s roleSetState) {
			owner, err := c.RoleSetOwners.RoleSetOwner(s.tenant)
			if err != nil || missing(owner) {
				rejectRoleSet(w, r, identityhttp.ErrUnavailable)
				return
			}
			out, err := owner.AdminUserRoleSetWithAdmission(r.Context(), s.request, s.admission)
			if err != nil {
				writeRoleSetFailure(w, err)
				return
			}
			if out.Validate(s.request) != nil {
				// The owner answered after its command ran; the outcome is
				// not known to be uncommitted, so it is never a 503.
				writeUnknownCommit(w, "")
				return
			}
			writeJSON(w, http.StatusOK, roleSetResponse(s.request, out))
		},
	})
}

func rejectRoleSet(w http.ResponseWriter, r *http.Request, err error) {
	var origin identityhttp.OriginError
	var csrf identityhttp.CSRFError
	if errors.As(err, &origin) || errors.As(err, &csrf) {
		err = requestFailure{status: 403, code: "forbidden"}
	}
	if errors.As(err, new(identityhttp.DecodeError)) {
		err = requestFailure{status: 400, code: "invalid_request"}
	}
	var specific requestFailure
	if errors.As(err, &specific) && specific.status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, specific.status, struct {
			Error string `json:"error"`
		}{specific.code})
		return
	}
	reject(w, r, err)
}

type roleSetDecision struct {
	Outcome  string `json:"outcome"`
	Revision uint64 `json:"revision"`
}

type roleSetProjection struct {
	UserID       string   `json:"user_id"`
	Roles        []string `json:"roles"`
	StatementIDs []string `json:"statement_ids"`
	Revision     uint64   `json:"revision"`
}

type roleSetBody struct {
	Decision         roleSetDecision    `json:"decision"`
	Projection       *roleSetProjection `json:"projection,omitempty"`
	AuthorityVersion uint64             `json:"authority_version,omitempty"`
}

func roleSetResponse(r authorization.AdminUserRoleSetRequest, out authorization.AdminUserRoleSetResult) roleSetBody {
	body := roleSetBody{Decision: roleSetDecision{Outcome: "deny", Revision: uint64(out.Decision.Revision)}}
	if out.Decision.Outcome != authorization.Allow {
		return body
	}
	statements := make([]string, len(out.Projection.StatementIDs))
	for i, id := range out.Projection.StatementIDs {
		statements[i] = string(id)
	}
	body.Decision.Outcome = "allow"
	body.Projection = &roleSetProjection{UserID: string(r.Target.ID), Roles: append([]string{}, out.Projection.Roles...), StatementIDs: statements, Revision: uint64(out.Projection.Revision)}
	body.AuthorityVersion = out.AuthorityVersion
	return body
}

// writeRoleSetFailure maps the owner's closed error kinds. An unknown commit
// keeps its original command identity so the caller can reconcile it.
func writeRoleSetFailure(w http.ResponseWriter, err error) {
	var failure *authorization.AdminUserRoleSetError
	if !errors.As(err, &failure) {
		writeUnknownCommit(w, "")
		return
	}
	switch failure.Kind() {
	case authorization.AdminUserRoleSetInvalidInput:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	case authorization.AdminUserRoleSetUnauthenticated, authorization.AdminUserRoleSetForbidden:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
	case authorization.AdminUserRoleSetConflict:
		code := "conflict"
		if errors.Is(err, ErrCatalogRevisionMoved) {
			code = "catalog_revision_moved"
		}
		writeJSON(w, http.StatusConflict, map[string]string{"error": code})
	case authorization.AdminUserRoleSetRateLimited:
		if retry := failure.RetryAfter(); retry >= time.Second && retry <= time.Minute {
			w.Header().Set("Retry-After", retryAfterSeconds(retry))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	case authorization.AdminUserRoleSetUnknownCommit:
		writeUnknownCommit(w, string(failure.CommandID()))
	case authorization.AdminUserRoleSetUnavailable, authorization.AdminUserRoleSetCancelled, authorization.AdminUserRoleSetDeadlineExceeded:
		// The owner journaled a definite not-committed result.
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	default:
		writeUnknownCommit(w, "")
	}
}

// writeUnknownCommit answers 202 for an outcome that is not known to be
// uncommitted: an unknown commit, an owner answer that fails validation, or
// an error outside the owner's closed set. A 503 always means nothing was
// committed, so these never answer 503. The command ID is included when it
// parses, so the caller can reconcile it.
func writeUnknownCommit(w http.ResponseWriter, command string) {
	body := map[string]string{"commit_outcome": "unknown"}
	if _, err := identity.ParseCommandID(command); err == nil {
		body["command_id"] = command
	}
	writeJSON(w, http.StatusAccepted, body)
}

func decodeRoleSet(r *http.Request, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origin *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder) (roleSetState, error) {
	var zero roleSetState
	if r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != roleSetPath || r.URL.RawPath != "" {
		return zero, requestFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, requestFailure{status: 405, code: "method_not_allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	key, err := authorization.NewIdempotencyKey([]byte(r.Header.Get("Idempotency-Key")))
	if err != nil {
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
	if facts.Realm() != identityhttp.RealmTenant {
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
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	var target string
	var roles []string
	var statements []string
	var expected uint64
	if len(fields) != 4 {
		return zero, identityhttp.ErrInvalidInput
	}
	for name, dst := range map[string]any{"user_id": &target, "role_ids": &roles, "permission_ids": &statements, "expected_version": &expected} {
		raw, ok := fields[name]
		if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	token2, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, err
	}
	request := authorization.AdminUserRoleSetRequest{Target: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target)}, ExpectedVersion: expected, IdempotencyKey: key}
	for _, id := range roles {
		request.RoleIDs = append(request.RoleIDs, authorization.RoleID(id))
	}
	for _, id := range statements {
		request.PermissionIDs = append(request.PermissionIDs, authorization.StatementID(id))
	}
	return roleSetState{tenant: facts.TenantID(), facts: facts, credential: credential, csrf: token2, request: request}, nil
}
