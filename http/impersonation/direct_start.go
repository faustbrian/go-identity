package impersonationhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/session"
)

// DirectStartService owns keyed activation under an explicitly selected
// no-approval policy. It authenticates the ordinary session and stored CSRF,
// authorizes the exact target, then calls admission synchronously once before
// any retained key or receipt lookup. Only its original acknowledged invocation
// can disclose the credential pair. Implementations honor bounded contexts and
// support concurrent calls; AllowsDirectActivation is immutable configuration.
type DirectStartService interface {
	AllowsDirectActivation() bool
	StartWithoutApprovalWithAdmission(context.Context, impersonationpg.KeyedDirectStartInput, func(context.Context, identity.UserID) error) (impersonationpg.StoppableActivationResult, error)
}

// DirectStartRate selects the shared administrative quota. Successful admission
// returns no retry hint. Only audited ErrRateLimited decisions return whole
// seconds in 1..60. Implementations support concurrent bounded calls.
type DirectStartRate interface {
	Configured() bool
	AdmitImpersonationStart(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// DirectStartConfig selects mapped HTTPS tenant ingress, the original ordinary
// cookie and synchronizer, and explicit native direct activation/shared quota.
type DirectStartConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             DirectStartService
	Rate               DirectStartRate
	MaximumDuration    time.Duration
}

// NewDirectStartFeature opts into the canonical Start route with no preceding
// grant or approval. Select it instead of approved Start, never alongside it.
// It performs no runtime I/O and selects no other impersonation operation.
func NewDirectStartFeature(c DirectStartConfig) (identityhttp.Feature, error) {
	if missingOwner(c.Native) || !c.Native.AllowsDirectActivation() || missingOwner(c.Rate) || !c.Rate.Configured() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	ingress, err := newCookieIngress(c.Network, c.TrustedOrigins, c.OriginalCookieName, c.MaximumDuration)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h := directStartHandler{cookieIngress: ingress, native: c.Native, rate: c.Rate}
	op, err := canonicalCookieOperation(startOperation.OperationID, h)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = directStartWire(ingress.parentCookie)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/impersonation", Operations: []identityhttp.OperationDescriptor{op}})
}

type directStartHandler struct {
	cookieIngress
	native DirectStartService
	rate   DirectStartRate
}

func (h directStartHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeJSON(w, http.StatusBadRequest, startFailure("invalid_request"))
		return
	}
	if r.URL.Path != startPath || r.URL.EscapedPath() != startPath {
		writeJSON(w, http.StatusNotFound, startFailure("not_found"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, startFailure("method_not_allowed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decodeDirectStart(r.WithContext(ctx))
	if err != nil {
		status, code := transportError(err)
		writeJSON(w, status, startFailure(code))
		return
	}
	if ctx.Err() != nil {
		writeJSON(w, http.StatusServiceUnavailable, startFailure("unavailable"))
		return
	}
	var attempted bool
	var actor identity.UserID
	var retry time.Duration
	var admissionErr error
	result, err := h.native.StartWithoutApprovalWithAdmission(ctx, input, func(bounded context.Context, authenticated identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !validQuorumUser(authenticated) || authenticated == input.Target {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		attempted, actor = true, authenticated
		retry, admissionErr = h.rate.AdmitImpersonationStart(bounded, facts, actor)
		if bounded.Err() != nil || ctx.Err() != nil {
			retry, admissionErr = 0, identity.UnavailableError{}
			return admissionErr
		}
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
			return admissionErr
		}
		if admissionErr != nil || retry != 0 {
			admissionErr = identity.UnavailableError{}
		}
		return admissionErr
	})
	switch {
	case errors.Is(admissionErr, identityhttp.ErrRateLimited):
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		writeJSON(w, http.StatusTooManyRequests, startFailure("rate_limited"))
	case admissionErr != nil:
		writeJSON(w, http.StatusServiceUnavailable, startFailure("unavailable"))
	case !attempted:
		// Authentication and exact-target denial may precede quota. A receipt
		// cannot confer correlation custody without successful admission.
		status, code := http.StatusServiceUnavailable, "unavailable"
		if err != nil && result.Receipt.Outcome == identity.CommitOutcomeInvalid {
			status, code = transportError(err)
		}
		writeJSON(w, status, startFailure(code))
	default:
		h.writeDirectStart(ctx, w, input, actor, result, err)
	}
}

func (h directStartHandler) decodeDirectStart(r *http.Request) (impersonationpg.KeyedDirectStartInput, identityhttp.NetworkFacts, error) {
	var input impersonationpg.KeyedDirectStartInput
	var empty identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return input, empty, identityhttp.DecodeError{}
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	facts, err := h.facts(r)
	if err != nil {
		return input, empty, err
	}
	ordinary, _, err := h.decoder.CookieBearer(r, h.parentCookie, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, empty, err
	}
	var target, reason string
	var permissions []string
	var seconds int
	if len(fields) != 4 || json.Unmarshal(fields["targetID"], &target) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
		json.Unmarshal(fields["scope"], &permissions) != nil || json.Unmarshal(fields["durationSeconds"], &seconds) != nil || seconds < 1 || seconds > 900 {
		return input, empty, identityhttp.DecodeError{}
	}
	if _, err := impersonation.NewActor(facts.TenantID(), identity.UserID(target)); err != nil {
		return input, empty, err
	}
	scope, err := impersonation.NewScope(permissions)
	if err != nil {
		return input, empty, err
	}
	private, err := impersonation.NewReason(reason)
	if err != nil {
		return input, empty, err
	}
	csrf, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	return impersonationpg.KeyedDirectStartInput{
		Authentication: impersonationpg.Authentication{Tenant: facts.TenantID(), Bearer: ordinary, CSRF: csrf},
		Target:         identity.UserID(target), Scope: scope, Reason: private, Duration: time.Duration(seconds) * time.Second,
		Network: facts.ClientIP().String(), Key: key,
	}, facts, nil
}

func (h directStartHandler) writeDirectStart(ctx context.Context, w http.ResponseWriter, input impersonationpg.KeyedDirectStartInput, actor identity.UserID, result impersonationpg.StoppableActivationResult, err error) {
	receipt := result.Receipt
	if identity.UserID(receipt.Binding.ActorID) != actor || receipt.Binding.UserID != input.Target ||
		!validCookieReceipt(receipt, startOperation, input.Authentication.Tenant, 0) {
		status, code := http.StatusServiceUnavailable, "unavailable"
		if err != nil && receipt.Outcome == identity.CommitOutcomeInvalid {
			status, code = transportError(err)
		}
		writeJSON(w, status, startFailure(code))
		return
	}
	// The validated initial native receipt owns the newly allocated grant ID.
	// Keep paired first delivery and metadata-only recovery with ordinary Start.
	startHandler{approvedVersion: 0}.writeStart(ctx, w, impersonationpg.KeyedStartInput{
		Authentication: input.Authentication, GrantID: impersonation.GrantID(receipt.Binding.RecordID),
	}, result, err)
}
