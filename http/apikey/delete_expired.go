package apikeyhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const deleteExpiredOperation = "identity.apikey.delete-expired"
const deleteExpiredPath = "/v1/apikey/delete-expired"

// DeleteExpiredInput borrows original cookie/CSRF custody and exact keyed page
// intent for one synchronous native call. It grants no actor authority and must
// not be retained, logged or serialized.
type DeleteExpiredInput struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	CSRF           session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
	Cursor         string
	Limit          uint16
	CorrelationID  string
}

// Format suppresses credentials and private page intent.
func (DeleteExpiredInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikeyhttp.DeleteExpiredInput(redacted)")
}

// MarshalJSON denies implicit custody serialization.
func (DeleteExpiredInput) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }

// MarshalText denies implicit text and map-key custody export.
func (DeleteExpiredInput) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }

// DeleteExpiredOwner authenticates the original cookie, checks stored CSRF and
// current tenant-wide administrator authority, then synchronously invokes admit
// exactly once with its derived actor before native work. Admission errors must
// prevent work. It retains neither input nor callback, honors bounded contexts,
// supports independent concurrent calls, and preserves original keyed results.
// Every error invalidates the entire result, including an apparent count.
type DeleteExpiredOwner interface {
	DeleteExpiredWithAdmission(context.Context, DeleteExpiredInput, func(context.Context, identity.UserID) error) (apikey.DeleteExpiredResult, error)
}

// DeleteExpiredRate borrows the existing shared rate.admin owner, never a new
// per-route budget. Facts must originate from the trusted resolver and user from
// current native authentication. An audited limit returns ErrRateLimited with
// 1..60 whole seconds; other failures have no retry hint. Calls honor context
// and concurrency. Admission grants no deletion authority.
type DeleteExpiredRate interface {
	Configured() bool
	AdmitAPIKeyDeleteExpired(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// DeleteExpiredConfig independently selects cookie administrator cleanup without
// enabling bearer API-key management. Network/origins are copied; borrowed owners
// must outlive concurrent requests. MaximumDuration is 1ms..30s and never extends
// an earlier inbound deadline. Construction performs no owner or network IO.
type DeleteExpiredConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             DeleteExpiredOwner
	Rate               DeleteExpiredRate
	MaximumDuration    time.Duration
}

// NewDeleteExpiredFeature constructs only canonical keyed POST
// /v1/apikey/delete-expired. It requires the exact trusted mapped HTTPS Origin,
// original __Host- session cookie, stored-session X-CSRF-Token and one original
// Idempotency-Key. Strict JSON contains required limit (1..500), optional cursor
// (at most 512 bytes) and optional correlationID (at most 128 printable ASCII
// bytes). Empty cursor starts a sweep; empty correlation uses the native default.
// There are no actor, tenant, owner, IP or bearer overrides. Only a
// confirmed native committed receipt discloses deleted and optional nextCursor;
// errors expose neither page data nor credentials and never alter cookies.
func NewDeleteExpiredFeature(c DeleteExpiredConfig) (identityhttp.Feature, error) {
	if missing(c.Native) || missing(c.Rate) || !c.Rate.Configured() ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		!strings.HasPrefix(c.OriginalCookieName, "__Host-") || c.OriginalCookieName == "__Host-" || len(c.OriginalCookieName) > 128 ||
		c.OriginalCookieName == "__Host-identity_impersonation" || c.OriginalCookieName == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: c.OriginalCookieName, Value: "x", Path: "/", Secure: true}).Valid() != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h := deleteExpiredHandler{network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: c.OriginalCookieName, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/apikey", OperationID: deleteExpiredOperation, Handler: &protectedHandler{pipeline: h},
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = deleteExpiredWire(c.OriginalCookieName)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: []identityhttp.OperationDescriptor{op}})
}

type deleteExpiredHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   DeleteExpiredOwner
	rate     DeleteExpiredRate
	duration time.Duration
}

func (h deleteExpiredHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		reject(w, r, identityhttp.ErrInvalidInput)
		return
	}
	if r.URL.Path != deleteExpiredPath || r.URL.EscapedPath() != deleteExpiredPath {
		reject(w, r, failure{status: 404, code: "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		reject(w, r, failure{status: 405, code: "method_not_allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		reject(w, r, err)
		return
	}
	if ctx.Err() != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	var attempted bool
	var actor identity.UserID
	var admissionErr error
	var retry time.Duration
	result, err := h.native.DeleteExpiredWithAdmission(ctx, input, func(bounded context.Context, user identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !deleteExpiredID(string(user)) {
			attempted, retry, admissionErr = true, 0, identityhttp.ErrUnavailable
			return admissionErr
		}
		deadline, hasDeadline := bounded.Deadline()
		outerDeadline, _ := ctx.Deadline()
		if !hasDeadline || deadline.After(outerDeadline) {
			attempted, retry, admissionErr = true, 0, identityhttp.ErrUnavailable
			return admissionErr
		}
		attempted, actor = true, user
		retry, admissionErr = h.rate.AdmitAPIKeyDeleteExpired(bounded, facts, user)
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
			return admissionErr
		}
		if admissionErr != nil || retry != 0 {
			retry, admissionErr = 0, identityhttp.ErrUnavailable
		}
		return admissionErr
	})
	switch {
	case ctx.Err() != nil:
		reject(w, r, identityhttp.ErrUnavailable)
	case errors.Is(admissionErr, identityhttp.ErrRateLimited):
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		reject(w, r, failure{status: 429, code: "rate_limited"})
	case admissionErr != nil:
		reject(w, r, identityhttp.ErrUnavailable)
	case err != nil:
		if errors.Is(err, session.ErrUnauthenticated) || errors.Is(err, session.ErrCSRFDenied) {
			err = failure{status: 403, code: "forbidden"}
		}
		reject(w, r, err)
	case attempted && deleteExpiredReceiptValid(input, actor, result.Receipt) && result.Receipt.Outcome == identity.CommitOutcomeConflict:
		reject(w, r, failure{status: 409, code: "conflict"})
	case !attempted || !deleteExpiredConfirmed(input, actor, result):
		reject(w, r, identityhttp.ErrUnavailable)
	default:
		writeJSON(w, 200, struct {
			Deleted    uint32 `json:"deleted"`
			NextCursor string `json:"nextCursor,omitempty"`
		}{result.Deleted, result.NextCursor})
	}
}

func (h deleteExpiredHandler) decode(r *http.Request) (DeleteExpiredInput, identityhttp.NetworkFacts, error) {
	var input DeleteExpiredInput
	var noFacts identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return input, noFacts, failure{status: 421, code: "misdirected_request"}
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return input, noFacts, failure{status: 403, code: "forbidden"}
	}
	bearer, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	for name := range fields {
		if name != "limit" && name != "cursor" && name != "correlationID" {
			return input, noFacts, identityhttp.ErrInvalidInput
		}
	}
	var limit uint16
	if json.Unmarshal(fields["limit"], &limit) != nil || limit < 1 || limit > 500 {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	var cursor, correlation string
	if raw, present := fields["cursor"]; present && (len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &cursor) != nil || cursor != "" && !metadataCursor(cursor)) {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	if raw, present := fields["correlationID"]; present && (len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &correlation) != nil || correlation != "" && !deleteExpiredID(correlation)) {
		return input, noFacts, identityhttp.ErrInvalidInput
	}
	csrf, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, noFacts, failure{status: 403, code: "forbidden"}
	}
	input = DeleteExpiredInput{TenantID: facts.TenantID(), Credential: credential, CSRF: csrf, IdempotencyKey: key, Limit: limit, Cursor: cursor, CorrelationID: correlation}
	return input, facts, nil
}

func deleteExpiredID(s string) bool {
	if len(s) > 128 || s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

func deleteExpiredConfirmed(in DeleteExpiredInput, actor identity.UserID, out apikey.DeleteExpiredResult) bool {
	r := out.Receipt
	// The native expiry owner retains count/cursor only for this exact committed
	// batch receipt (apikey/postgres/delete_expired_result.go), including replay.
	return deleteExpiredReceiptValid(in, actor, r) && r.Outcome == identity.CommitOutcomeCommitted &&
		r.Feature.BeforeVersion == 0 && r.Feature.AfterVersion == 1 &&
		out.Deleted <= uint32(in.Limit) && (out.NextCursor == "" || len(out.NextCursor) <= 512 && metadataCursor(out.NextCursor))
}

func deleteExpiredReceiptValid(in DeleteExpiredInput, actor identity.UserID, r identity.CommandResult) bool {
	b := r.Binding
	op := identity.FeatureOperation{Owner: "identity/apikey", OperationID: deleteExpiredOperation, SchemaID: "apikey-delete-expired-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if r.Validate() != nil || b.ValidateFor(op) != nil || r.Feature == nil || r.Feature.Operation != op {
		return false
	}
	if b.TenantID != in.TenantID || b.UserID != actor || b.ActorID != identity.ActorID(actor) || b.ActorKind != authorization.SubjectUser {
		return false
	}
	return b.AnonymousFlowID == "" && b.LinkMode == 0 && b.RecordID == string(b.CommandID)
}
