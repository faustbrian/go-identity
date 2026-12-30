package passwordhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const adminPasswordSetOperation = "identity.admin.user-password-set"
const adminPasswordSetPath = "/v1/admin/user-password-set"

// AdminPasswordSetRate borrows the shared atomic administrative budget owner.
// Facts must come from the selected resolver and actor from current native
// admission. A bounded RetryAfter accompanies only an audited limited result.
type AdminPasswordSetRate interface {
	Configured() bool
	AdmitAdminPasswordSet(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AdminPasswordSetConfig explicitly selects the non-forced administrative
// password replacement profile. Sessions reads the same native primary as
// Service; its subject is preliminary, never an administrative permission.
// Service independently checks fresh password/TOTP, CSRF, target authorization
// and original-key custody before one native transition. Dependencies and Now
// are concurrent-safe borrowed owners. MaximumDuration is 1ms..30s and never
// extends an inbound deadline. Omission exposes no route.
type AdminPasswordSetConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Service         password.KeyedAdminPasswordSetService
	Rate            AdminPasswordSetRate
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (AdminPasswordSetConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordhttp.AdminPasswordSetConfig(redacted)"))
}
func (AdminPasswordSetConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (AdminPasswordSetConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (AdminPasswordSetConfig) LogValue() slog.Value {
	return slog.StringValue("passwordhttp.AdminPasswordSetConfig(redacted)")
}

// AdminPasswordSetResponse is secret-free original-command metadata. Positive
// versions and completed revocation require an error-free known commitment.
// Unknown or failed responses never assert rollback or a password change.
type AdminPasswordSetResponse struct {
	CommandID         identity.CommandID          `json:"commandID,omitempty"`
	CommitOutcome     string                      `json:"commitOutcome"`
	CredentialVersion uint64                      `json:"credentialVersion,omitempty"`
	SessionRevocation *AdminPasswordSetRevocation `json:"sessionRevocation,omitempty"`
	Error             string                      `json:"error,omitempty"`
}

// AdminPasswordSetRevocation projects only the original native revocation
// observation, never a current authority snapshot or affected session count.
type AdminPasswordSetRevocation struct {
	Status           string `json:"status"`
	AuthorityVersion uint64 `json:"authorityVersion"`
}

// NewAdminPasswordSetHandler accepts exactly the canonical POST and five JSON
// fields. ForceChange must be explicitly false until the separate forced-change
// admission profile is selected; sessionDisposition must be revoke-all. Exactly
// one original key, secure cookie, synchronizer and trusted Origin are required.
// No alternate credential channel, automatic retry or transport recovery exists.
func NewAdminPasswordSetHandler(c AdminPasswordSetConfig) (http.Handler, error) {
	if !c.Sessions.Configured() || nilOwner(c.Service) || nilOwner(c.Rate) || !c.Rate.Configured() || c.PolicyRevision == 0 || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil || cookie.Name == "__Host-identity_impersonation" || cookie.Name == "__Host-identity_impersonation_csrf" {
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
	return &adminPasswordSetHandler{c: c, network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: cookie.Name}, nil
}

type adminPasswordSetHandler struct {
	c       AdminPasswordSetConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	origin  *identityhttp.OriginGuard
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

func (h *adminPasswordSetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	out := AdminPasswordSetResponse{CommitOutcome: "none"}
	fail := func(status int, code string) {
		out.CredentialVersion = 0
		out.SessionRevocation = nil
		out.Error = code
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
	if r == nil || r.URL == nil {
		fail(400, "invalid_request")
		return
	}
	if r.URL.Path != adminPasswordSetPath || r.URL.EscapedPath() != adminPasswordSetPath {
		fail(404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.c.MaximumDuration)
	defer cancel()
	r = r.WithContext(ctx)
	input, facts, err := h.decode(r)
	defer input.NewPassword.Destroy()
	if err != nil {
		status, code := adminPasswordSetError(err)
		fail(status, code)
		return
	}
	read, err := h.c.Sessions.Get(ctx, session.GetRequest{TenantID: input.TenantID, Credential: adminPasswordSetCredential(input)})
	if err != nil || ctx.Err() != nil {
		fail(503, "unavailable")
		return
	}
	if !read.Authenticated {
		fail(401, "denied")
		return
	}
	if now := h.c.Now(); read.ValidateAt(now) != nil {
		// An expired session is one class across the password handlers;
		// any other validation failure stays unavailable.
		if sessionExpired(read, now) {
			fail(401, "denied")
		} else {
			fail(503, "unavailable")
		}
		return
	}
	actor, err := read.Session.Bindings()
	if err != nil || actor.TenantID != input.TenantID {
		fail(503, "unavailable")
		return
	}
	input.Caller = authorization.DecisionContext{PolicyRevision: h.c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(input.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor.UserID)}, Action: adminPasswordSetOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(input.TargetSubjectID)}}}
	var attempted, expired bool
	var admissionErr error
	var retry time.Duration
	// From here the owner may commit, so an answer without a validated
	// projection reports "unknown", never "none".
	out.CommitOutcome = "unknown"
	result, err := h.c.Service.SetWithAdmission(ctx, input, func(bounded context.Context, user identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || user != actor.UserID {
			attempted = true
			admissionErr = identity.UnavailableError{}
			return admissionErr
		}
		// Only a session past its lifetime is reported as expired; a lapsed
		// read window or a clock fault stays unavailable.
		if now := h.c.Now(); read.ValidateAt(now) != nil {
			attempted, expired = true, sessionExpired(read, now)
			admissionErr = identity.UnavailableError{}
			return admissionErr
		}
		deadline, ok := bounded.Deadline()
		outer, _ := ctx.Deadline()
		if !ok || deadline.After(outer) {
			attempted = true
			admissionErr = identity.UnavailableError{}
			return admissionErr
		}
		attempted = true
		retry, admissionErr = h.c.Rate.AdmitAdminPasswordSet(bounded, facts, user)
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
			return admissionErr
		}
		if admissionErr != nil || retry != 0 {
			admissionErr = identity.UnavailableError{}
		}
		return admissionErr
	})
	projection := &firstPasswordAttempt{}
	if !projectFirstPasswordResult(projection, password.KeyedFirstPasswordResult{CommandID: result.CommandID, Outcome: result.Outcome}) {
		fail(503, "unavailable")
		return
	}
	out.CommandID, out.CommitOutcome = projection.out.CommandID, projection.out.CommitOutcome
	if ctx.Err() != nil {
		fail(503, "unavailable")
		return
	}
	if errors.Is(admissionErr, identityhttp.ErrRateLimited) {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		fail(429, "rate_limited")
		return
	}
	if expired && admissionErr != nil || err != nil && result.Outcome != identity.CommitOutcomeCommitted && errors.As(err, new(identity.ForbiddenError)) && sessionExpired(read, h.c.Now()) {
		// The session expired before admission or during the attempt.
		fail(401, "denied")
		return
	}
	if admissionErr != nil {
		fail(503, "unavailable")
		return
	}
	if err != nil {
		status, code := adminPasswordSetError(err)
		fail(status, code)
		return
	}
	revocation, revocationErr := result.SessionRevocation.Bindings()
	if !attempted || result.Outcome != identity.CommitOutcomeCommitted || result.CredentialVersion < 2 || revocationErr != nil || revocation.CommandID != result.CommandID || revocation.Outcome != result.Outcome || revocation.Status != identity.RevocationCompleted || revocation.AuthorityVersion == 0 {
		fail(503, "unavailable")
		return
	}
	out.CredentialVersion = result.CredentialVersion
	out.SessionRevocation = &AdminPasswordSetRevocation{Status: "completed", AuthorityVersion: revocation.AuthorityVersion}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}

func adminPasswordSetCredential(r password.KeyedAdminPasswordSetRequest) session.Credential {
	token, _ := session.ParseToken(r.Session.Token())
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	return credential
}

func (h *adminPasswordSetHandler) decode(r *http.Request) (password.KeyedAdminPasswordSetRequest, identityhttp.NetworkFacts, error) {
	var input password.KeyedAdminPasswordSetRequest
	var none identityhttp.NetworkFacts
	bad := func() (password.KeyedAdminPasswordSetRequest, identityhttp.NetworkFacts, error) {
		return input, none, identityhttp.DecodeError{}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return bad()
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return input, none, err
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		return input, none, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return bad()
	}
	if _, err = h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return input, none, err
	}
	credential, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return input, none, err
	}
	if _, err = session.ParseToken(credential.Token()); err != nil {
		return bad()
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, none, err
	}
	var target, value, disposition, reason string
	var force bool
	if len(fields) != 5 {
		return bad()
	}
	for name, dst := range map[string]any{"userID": &target, "newPassword": &value, "forceChange": &force, "sessionDisposition": &disposition, "reason": &reason} {
		raw, ok := fields[name]
		if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
			return bad()
		}
	}
	if _, err := identity.ParseSubjectID(target); err != nil {
		return bad()
	}
	if len(value) == 0 || len(value) > 1<<20 || force || disposition != "revoke-all" || len(reason) == 0 || len(reason) > 1024 || !utf8.ValidString(reason) {
		return bad()
	}
	csrf, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, none, err
	}
	raw := []byte(value)
	secret, err := primitive.NewSecret(raw)
	clear(raw)
	if err != nil {
		return bad()
	}
	input = password.KeyedAdminPasswordSetRequest{TenantID: facts.TenantID(), TargetSubjectID: identity.SubjectID(target), Session: credential, CSRFToken: csrf, NewPassword: secret, ForceChange: force, SessionDisposition: session.NewRevokeAllPolicy(), Reason: reason, IdempotencyKey: key, Origin: facts.Origin(), Network: facts.ClientIP().String()}
	return input, facts, nil
}

func adminPasswordSetError(err error) (int, string) {
	var denied identity.ForbiddenError
	var conflict identity.ConflictError
	var busy identity.InProgressError
	var malformed identityhttp.DecodeError
	var origin identityhttp.OriginError
	var csrf identityhttp.CSRFError
	switch {
	case errors.As(err, &denied), errors.As(err, &origin), errors.As(err, &csrf):
		return 403, "denied"
	case errors.As(err, &conflict):
		return 409, "conflict"
	case errors.As(err, &busy):
		return 409, "in_progress"
	case errors.As(err, &malformed), errors.Is(err, identityhttp.ErrInvalidInput):
		return 400, "invalid_request"
	default:
		return 503, "unavailable"
	}
}
