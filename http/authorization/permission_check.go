package authorizationhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// permissionCheckQuery is the closed GET query. Only IDs are on the wire:
// hypothetical groups and attributes are not accepted in v1. revision is
// optional; when absent the question is asked at the catalog's current
// revision, which the answer echoes.
var permissionCheckFields = map[string]bool{"subject_kind": true, "subject_id": true, "action": true, "resource_type": true, "resource_id": true, "revision": true}

type permissionCheckState struct {
	tenant     identity.TenantID
	credential session.Credential
	facts      identityhttp.NetworkFacts
	question   authorization.Request
	revision   authorization.Revision
	original   session.GetResult
	actor      identity.UserID
}

type requestFailure struct {
	status int
	code   string
	retry  time.Duration
}

func (e requestFailure) Error() string { return "authorizationhttp: " + e.code }

func reject(w http.ResponseWriter, _ *http.Request, err error) {
	f := requestFailure{status: 503, code: "unavailable"}
	if errors.Is(err, identityhttp.ErrInvalidInput) {
		f = requestFailure{status: 400, code: "invalid_request"}
	}
	var specific requestFailure
	if errors.As(err, &specific) {
		f = specific
	}
	if f.retry > 0 {
		w.Header().Set("Retry-After", retryAfterSeconds(f.retry))
	}
	if f.status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodGet)
	}
	writeJSON(w, f.status, struct {
		Error string `json:"error"`
	}{f.code})
}

func retryAfterSeconds(retry time.Duration) string {
	return strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10)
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

func newPermissionCheckHandler(c Config) (http.Handler, error) {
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
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[permissionCheckState]{MaximumDuration: c.MaximumDuration, Reject: reject,
		Decode: func(r *http.Request) (permissionCheckState, error) {
			return decodePermissionCheck(r, cookie.Name, network, decoder, c.Now)
		},
		Authenticate: func(r *http.Request, s permissionCheckState) (permissionCheckState, error) {
			got, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.tenant, Credential: s.credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !got.Authenticated || got.ValidateAt(c.Now()) != nil {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			binding, err := got.Session.Bindings()
			if err != nil || binding.TenantID != s.tenant || binding.Authentication.Kind != session.AuthenticationVerified {
				return s, requestFailure{status: 403, code: "forbidden"}
			}
			s.original, s.actor = got, binding.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s permissionCheckState) error {
			admitted, err := c.SafeRate.Admit(r.Context(), s.facts, permissionCheckOperation, s.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) && admitted.RetryAfter >= time.Second && admitted.RetryAfter <= time.Minute {
				return requestFailure{status: 429, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed || r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s permissionCheckState) {
			owner, err := c.Owners.AuthorizationService(s.tenant)
			if err != nil || missing(owner) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			out, revision, err := askOnce(r, c, owner, s, true)
			if err != nil {
				reject(w, r, err)
				return
			}
			if out.Validate(revision) != nil || r.Context().Err() != nil || s.original.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			outcome := "deny"
			if out.Decision.Outcome == authorization.Allow {
				outcome = "allow"
			}
			writeJSON(w, http.StatusOK, permissionCheckResponse{Decision: permissionCheckDecision{Outcome: outcome, Revision: uint64(revision)}})
		},
	})
}

// askOnce asks the owner, retrying at most once. A filled-in revision that
// the owner refuses as invalid may have raced a catalog change: the current
// revision is read again, and only if it moved is the question asked once
// more at the new one (a second refusal is a 409 revision_conflict). If it did
// not move, the refusal is about the question itself and stays a 400. An
// Unavailable answer, which the owner gives when the actor's authority
// changed during the check, is asked once more before it becomes a 503.
func askOnce(r *http.Request, c Config, owner authorization.AuthorizationService, s permissionCheckState, retry bool) (authorization.AdminPermissionCheckResult, authorization.Revision, error) {
	filled := s.revision == 0
	revision := s.revision
	if filled {
		// The owner authorizes the actor before it compares revisions, so
		// filling the current one reveals it only to an allowed actor.
		current, err := c.Revisions.CurrentRevision(r.Context())
		if err != nil || current == 0 {
			return authorization.AdminPermissionCheckResult{}, 0, identityhttp.ErrUnavailable
		}
		revision = current
	}
	out, err := askAt(r, owner, s, revision)
	if err == nil {
		return out, revision, nil
	}
	kind := permissionCheckKind(err)
	switch {
	case !retry || r.Context().Err() != nil:
		if filled && kind == authorization.AdminPermissionCheckInvalidInput {
			return authorization.AdminPermissionCheckResult{}, 0, requestFailure{status: 409, code: "revision_conflict"}
		}
		return authorization.AdminPermissionCheckResult{}, 0, permissionCheckFailure(err)
	case filled && kind == authorization.AdminPermissionCheckInvalidInput:
		again, readErr := c.Revisions.CurrentRevision(r.Context())
		if readErr != nil || again == 0 {
			return authorization.AdminPermissionCheckResult{}, 0, identityhttp.ErrUnavailable
		}
		if again == revision {
			return authorization.AdminPermissionCheckResult{}, 0, permissionCheckFailure(err)
		}
		return askOnce(r, c, owner, s, false)
	case kind == authorization.AdminPermissionCheckUnavailable:
		return askOnce(r, c, owner, s, false)
	default:
		return authorization.AdminPermissionCheckResult{}, 0, permissionCheckFailure(err)
	}
}

func askAt(r *http.Request, owner authorization.AuthorizationService, s permissionCheckState, revision authorization.Revision) (authorization.AdminPermissionCheckResult, error) {
	return owner.AdminPermissionCheck(r.Context(), authorization.AdminPermissionCheckRequest{
		Actor:   authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.actor)},
		Context: authorization.DecisionContext{PolicyRevision: revision, Request: s.question},
	})
}

func permissionCheckKind(err error) authorization.AdminPermissionCheckErrorKind {
	var failure *authorization.AdminPermissionCheckError
	if errors.As(err, &failure) {
		return failure.Kind()
	}
	return 0
}

type permissionCheckResponse struct {
	Decision permissionCheckDecision `json:"decision"`
}

type permissionCheckDecision struct {
	Outcome  string `json:"outcome"`
	Revision uint64 `json:"revision"`
}

func permissionCheckFailure(err error) error {
	var failure *authorization.AdminPermissionCheckError
	if !errors.As(err, &failure) {
		return identityhttp.ErrUnavailable
	}
	switch failure.Kind() {
	case authorization.AdminPermissionCheckInvalidInput:
		return requestFailure{status: 400, code: "invalid_request"}
	case authorization.AdminPermissionCheckUnauthenticated, authorization.AdminPermissionCheckForbidden:
		return requestFailure{status: 403, code: "forbidden"}
	case authorization.AdminPermissionCheckRateLimited:
		if retry := failure.RetryAfter(); retry >= time.Second && retry <= time.Minute {
			return requestFailure{status: 429, code: "rate_limited", retry: retry}
		}
		return identityhttp.ErrUnavailable
	case authorization.AdminPermissionCheckUnavailable, authorization.AdminPermissionCheckCancelled, authorization.AdminPermissionCheckDeadlineExceeded:
		return identityhttp.ErrUnavailable
	default:
		return identityhttp.ErrUnavailable
	}
}

func decodePermissionCheck(r *http.Request, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, now func() time.Time) (permissionCheckState, error) {
	var zero permissionCheckState
	if r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != permissionCheckPath || r.URL.RawPath != "" {
		return zero, requestFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodGet {
		return zero, requestFailure{status: 405, code: "method_not_allowed"}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	// The cookie is ambient, so a cross-site request or a top-level
	// navigation must not be able to ask with the administrator's session.
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") || strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "navigate") {
		return zero, requestFailure{status: 403, code: "forbidden"}
	}
	if r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Body != nil && r.Body != http.NoBody || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	query, err := decoder.Query(r)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	for name, values := range query {
		if !permissionCheckFields[name] || len(values) != 1 || !boundedText(values[0]) {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	for _, required := range []string{"subject_kind", "subject_id", "action", "resource_type"} {
		if _, ok := query[required]; !ok {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	var revision authorization.Revision
	if values, ok := query["revision"]; ok {
		n, err := strconv.ParseUint(values[0], 10, 64)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != values[0] {
			return zero, identityhttp.ErrInvalidInput
		}
		revision = authorization.Revision(n)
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
	question := authorization.Request{
		Subject:     authorization.Subject{Kind: authorization.SubjectKind(query.Get("subject_kind")), ID: authorization.SubjectID(query.Get("subject_id"))},
		Action:      authorization.Action(query.Get("action")),
		Resource:    authorization.Resource{Type: authorization.ResourceType(query.Get("resource_type")), ID: authorization.ResourceID(query.Get("resource_id"))},
		Tenant:      authorization.TenantID(facts.TenantID()),
		Environment: authorization.Environment{Time: now().UTC()},
	}
	if question.Validate() != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	return permissionCheckState{tenant: facts.TenantID(), credential: credential, facts: facts, question: question, revision: revision}, nil
}

func boundedText(v string) bool {
	return v != "" && len(v) <= 256 && utf8.ValidString(v)
}
