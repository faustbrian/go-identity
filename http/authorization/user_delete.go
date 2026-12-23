package authorizationhttp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	userDeleteOperation = identity.AdminUserDeleteOperation
	userDeletePath      = "/v1/admin/user-delete"
	// userDeleteSelfService is where an administrator deletes their own
	// account instead.
	userDeleteSelfService = "/v1/deletion/request"
)

// UserDeleteOwner is the native admin user deletion owner for one tenant. It
// must recheck the admission's session and stored synchronizer inside its
// protected Work and compare admission.Intent with UserDeleteIntent of the
// request it executes (postgres.AdminUserDeleteService.
// AdminUserDeleteWithAdmission with an admit hook that runs the session
// store's CSRF recheck), not only trust this route. It must never fall back
// to a deletion without that recheck.
type UserDeleteOwner interface {
	AdminUserDeleteWithAdmission(context.Context, identity.AdminUserDeleteRequest, session.AdminUserDeleteAdmission) (identity.AdminUserDeleteResult, error)
}

// UserDeleteOwners resolves the tenant-bound deletion owner. It returns an
// error, never a nil owner, for an unknown tenant.
type UserDeleteOwners interface {
	UserDeleteOwner(identity.TenantID) (UserDeleteOwner, error)
}

type userDeleteState struct {
	tenant     identity.TenantID
	facts      identityhttp.NetworkFacts
	credential session.Credential
	csrf       session.CSRFToken
	request    identity.AdminUserDeleteRequest
	admission  session.AdminUserDeleteAdmission
}

// userDeleteIntentAuthority is a fixed public authority for the request key
// digest inside the intent. It only canonicalizes the opaque key; it is not a
// secret and the intent is not proof of anything by itself.
var userDeleteIntentAuthority = sha256.Sum256([]byte("identity.admin.user-delete.intent-key.v1"))

// UserDeleteIntent is the digest that binds a session admission to one exact
// deletion request: tenant, actor, target, reason, every expected version,
// the retention policy and the request key. It starts with its own
// operation label, so it never equals another administrator write's intent.
// The route binds the admission to it, and the native owner's in-Work
// recheck compares it with the request it executes.
func UserDeleteIntent(tenant identity.TenantID, r identity.AdminUserDeleteRequest) ([32]byte, error) {
	if tenant == "" || r.Validate() != nil {
		return [32]byte{}, identityhttp.ErrInvalidInput
	}
	key, err := r.IdempotencyKey.Digest(userDeleteIntentAuthority)
	if err != nil {
		return [32]byte{}, identityhttp.ErrInvalidInput
	}
	h := sha256.New()
	write := func(part string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(part))))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(part))
	}
	write("identity.admin.user-delete.intent.v1")
	write(string(tenant))
	write(string(r.Actor))
	write(string(r.Target))
	write(string(r.Reason))
	for _, v := range []uint64{r.ExpectedUserVersion, r.ExpectedAuthorityVersion, r.ExpectedPrivacyEpoch, r.ExpectedLegalHoldVersion, r.RetentionPolicyVersion} {
		write(strconv.FormatUint(v, 10))
	}
	write(string(key[:]))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func userDeleteOperationDescriptor(c Config) (identityhttp.OperationDescriptor, error) {
	var none identityhttp.OperationDescriptor
	if missing(c.UserDeleteOwners) || missing(c.AdminRate) || !c.AdminRate.Configured() || c.CSRFKey.Version() == 0 || len(c.TrustedOrigins) == 0 {
		return none, identityhttp.ErrInvalidInput
	}
	h, err := newUserDeleteHandler(c)
	if err != nil {
		return none, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: userDeleteOperation, Handler: h,
		CSRF:                   adminWriteCSRF,
		MaximumSerializedBytes: maximumResponseBytes,
	})
	if err != nil {
		return none, err
	}
	if op.Wire, err = userDeleteWire(c.Cookie); err != nil {
		return none, err
	}
	return op, nil
}

func newUserDeleteHandler(c Config) (http.Handler, error) {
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
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[userDeleteState]{MaximumDuration: c.MaximumDuration, Reject: rejectRoleSet,
		Decode: func(r *http.Request) (userDeleteState, error) {
			return decodeUserDelete(r, cookie.Name, network, decoder, origin, csrf)
		},
		Authenticate: func(r *http.Request, s userDeleteState) (userDeleteState, error) {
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
			s.request.Actor = binding.UserID
			if s.request.Validate() != nil {
				return s, requestFailure{status: 400, code: "invalid_request"}
			}
			intent, err := UserDeleteIntent(s.tenant, s.request)
			if err != nil {
				return s, requestFailure{status: 400, code: "invalid_request"}
			}
			admission, err := c.Sessions.PrepareAdminUserDelete(got, s.tenant, intent, s.csrf, c.CSRFKey)
			if err != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			if _, actor, ok := admission.Actor(); !ok || actor != binding.UserID {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.admission = admission
			return s, nil
		},
		Admit: func(r *http.Request, s userDeleteState) error {
			retry, err := c.AdminRate.AdmitAuthorizationAdministration(r.Context(), s.facts, userDeleteOperation, s.request.Actor)
			if errors.Is(err, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
				return requestFailure{status: 429, code: "rate_limited", retry: retry}
			}
			if err != nil || r.Context().Err() != nil || s.admission.Validate(c.Sessions, c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s userDeleteState) {
			owner, err := c.UserDeleteOwners.UserDeleteOwner(s.tenant)
			if err != nil || missing(owner) {
				rejectRoleSet(w, r, identityhttp.ErrUnavailable)
				return
			}
			out, err := owner.AdminUserDeleteWithAdmission(r.Context(), s.request, s.admission)
			if err != nil {
				writeUserDeleteFailure(w, err)
				return
			}
			if out.Validate(s.request) != nil {
				// The owner answered after its command ran; the outcome is
				// not known to be uncommitted, so it is never a 503.
				writeUnknownCommit(w, string(out.CommandID))
				return
			}
			writeJSON(w, http.StatusOK, userDeleteResponse(out))
		},
	})
}

type userDeleteBody struct {
	CommandID              string `json:"command_id"`
	Status                 string `json:"status"`
	CascadeID              string `json:"cascade_id"`
	Generation             uint64 `json:"generation"`
	UserVersion            uint64 `json:"user_version"`
	AuthorityVersion       uint64 `json:"authority_version"`
	PrivacyEpoch           uint64 `json:"privacy_epoch"`
	LegalHold              bool   `json:"legal_hold"`
	LegalHoldVersion       uint64 `json:"legal_hold_version"`
	RetentionPolicyVersion uint64 `json:"retention_policy_version"`
}

func userDeleteResponse(out identity.AdminUserDeleteResult) userDeleteBody {
	return userDeleteBody{CommandID: string(out.CommandID), Status: "deletion-pending", CascadeID: string(out.CascadeID), Generation: out.Generation, UserVersion: out.UserVersion, AuthorityVersion: out.AuthorityVersion,
		PrivacyEpoch: out.PrivacyEpoch, LegalHold: out.LegalHold, LegalHoldVersion: out.LegalHoldVersion, RetentionPolicyVersion: out.RetentionPolicyVersion}
}

// writeUserDeleteFailure maps the owner's closed error kinds. A self-target
// refusal names the self-service route; an unknown commit, or an error outside
// the closed set, answers 202 with the command identity when it has one.
func writeUserDeleteFailure(w http.ResponseWriter, err error) {
	var failure identity.AdminUserDeleteError
	if !errors.As(err, &failure) {
		writeUnknownCommit(w, "")
		return
	}
	switch failure.Kind {
	case identity.AdminUserDeleteInvalidInput:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	case identity.AdminUserDeleteUnauthenticated, identity.AdminUserDeleteForbidden:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
	case identity.AdminUserDeleteSelfTarget:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "self_target", "self_service": userDeleteSelfService})
	case identity.AdminUserDeleteConflict:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "conflict"})
	case identity.AdminUserDeleteSoleOwner:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "sole_owner"})
	case identity.AdminUserDeleteLastAdministrator:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "last_administrator"})
	case identity.AdminUserDeleteOwnershipUnbounded:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "ownership_unbounded"})
	case identity.AdminUserDeleteUnknownCommit:
		writeUnknownCommit(w, string(failure.CommandID))
	case identity.AdminUserDeleteUnavailable, identity.AdminUserDeleteCancelled, identity.AdminUserDeleteDeadlineExceeded:
		// The owner journaled a definite not-committed result.
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	default:
		writeUnknownCommit(w, "")
	}
}

func decodeUserDelete(r *http.Request, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origin *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder) (userDeleteState, error) {
	var zero userDeleteState
	if r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != userDeletePath || r.URL.RawPath != "" {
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
	key, err := identity.NewIdempotencyKey([]byte(r.Header.Get("Idempotency-Key")))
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
	var target, reason string
	request := identity.AdminUserDeleteRequest{IdempotencyKey: key}
	destinations := map[string]any{"user_id": &target, "reason": &reason, "expected_user_version": &request.ExpectedUserVersion, "expected_authority_version": &request.ExpectedAuthorityVersion,
		"expected_privacy_epoch": &request.ExpectedPrivacyEpoch, "expected_legal_hold_version": &request.ExpectedLegalHoldVersion, "retention_policy_version": &request.RetentionPolicyVersion}
	if len(fields) != len(destinations) {
		return zero, identityhttp.ErrInvalidInput
	}
	for name, dst := range destinations {
		raw, ok := fields[name]
		if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	token2, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, err
	}
	request.Target, request.Reason = identity.UserID(target), identity.PolicyReason(reason)
	return userDeleteState{tenant: facts.TenantID(), facts: facts, credential: credential, csrf: token2, request: request}, nil
}
