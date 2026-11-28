package impersonationhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/session"
)

const requestPath = "/v1/impersonation/request"

var requestOperation = identity.FeatureOperation{
	Owner: "identity/impersonation", OperationID: "identity.impersonation.request",
	SchemaID: "impersonation-request", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
}

// RequestService authenticates the original session, validates its stored
// synchronizer and authorizes the exact target before calling admission once.
// Admission is synchronous and must succeed before the owner reads or creates
// a request-key mapping. The native journal owns effects and original receipts.
type RequestService interface {
	RequestWithAdmission(context.Context, impersonationpg.KeyedRequestInput, func(context.Context, identity.UserID) error) (identity.CommandResult, error)
}

// RequestRate is the configured shared administrative quota. Successful
// admission has no retry hint; only audited ErrRateLimited decisions carry
// whole seconds in 1..60. The owner supports concurrent bounded calls.
type RequestRate interface {
	Configured() bool
	AdmitImpersonationRequest(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// RequestConfig selects mapped HTTPS tenant ingress, the original ordinary
// cookie and synchronizer, and the native request and shared quota owners.
type RequestConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             RequestService
	Rate               RequestRate
	MaximumDuration    time.Duration
}

// NewRequestFeature selects only the keyed pending-grant request route for
// one explicit 1..32 approval profile. It never activates or issues credentials.
func NewRequestFeature(c RequestConfig, requiredApprovals int) (identityhttp.Feature, error) {
	if requiredApprovals < 1 || requiredApprovals > 32 || missingOwner(c.Native) || missingOwner(c.Rate) || !c.Rate.Configured() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	ingress, err := newCookieIngress(c.Network, c.TrustedOrigins, c.OriginalCookieName, c.MaximumDuration)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h := requestHandler{cookieIngress: ingress, native: c.Native, rate: c.Rate, requiredApprovals: requiredApprovals}
	op, err := canonicalCookieOperation(requestOperation.OperationID, h)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = requestWire(ingress.parentCookie, requiredApprovals)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/impersonation", Operations: []identityhttp.OperationDescriptor{op}})
}

type requestHandler struct {
	cookieIngress
	native            RequestService
	rate              RequestRate
	requiredApprovals int
}

func (h requestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeJSON(w, http.StatusBadRequest, requestFailure("invalid_request"))
		return
	}
	if r.URL.Path != requestPath || r.URL.EscapedPath() != requestPath {
		writeJSON(w, http.StatusNotFound, requestFailure("not_found"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, requestFailure("method_not_allowed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decodeRequest(r.WithContext(ctx))
	if err != nil {
		status, code := transportError(err)
		writeJSON(w, status, requestFailure(code))
		return
	}
	if err := ctx.Err(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, requestFailure("unavailable"))
		return
	}
	var attempted bool
	var actor identity.UserID
	var retry time.Duration
	var admissionErr error
	result, err := h.native.RequestWithAdmission(ctx, input, func(bounded context.Context, authenticated identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !validQuorumUser(authenticated) {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		attempted, actor = true, authenticated
		retry, admissionErr = h.rate.AdmitImpersonationRequest(bounded, facts, actor)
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
		writeJSON(w, http.StatusTooManyRequests, requestFailure("rate_limited"))
	case admissionErr != nil:
		writeJSON(w, http.StatusServiceUnavailable, requestFailure("unavailable"))
	case !attempted:
		// Authentication or exact-target authorization can fail before quota.
		// No command correlation is disclosed without admitted actor custody.
		status, code := http.StatusServiceUnavailable, "unavailable"
		if err != nil && result.Outcome == identity.CommitOutcomeInvalid {
			status, code = transportError(err)
		}
		writeJSON(w, status, requestFailure(code))
	default:
		h.writeRequest(ctx, w, input, actor, result, err)
	}
}

func (h requestHandler) decodeRequest(r *http.Request) (impersonationpg.KeyedRequestInput, identityhttp.NetworkFacts, error) {
	var input impersonationpg.KeyedRequestInput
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
	var seconds, required int
	if len(fields) != 5 || json.Unmarshal(fields["targetID"], &target) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
		json.Unmarshal(fields["scope"], &permissions) != nil || json.Unmarshal(fields["durationSeconds"], &seconds) != nil ||
		json.Unmarshal(fields["requiredApprovals"], &required) != nil || seconds < 1 || seconds > 900 || required != h.requiredApprovals {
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
	return impersonationpg.KeyedRequestInput{
		Authentication: impersonationpg.Authentication{Tenant: facts.TenantID(), Bearer: ordinary, CSRF: csrf},
		Target:         identity.UserID(target), Scope: scope, Reason: private, Duration: time.Duration(seconds) * time.Second,
		RequiredApprovals: required, Network: facts.ClientIP().String(), Key: key,
	}, facts, nil
}

type requestedGrant struct {
	GrantID           impersonation.GrantID `json:"grantID"`
	Status            impersonation.Status  `json:"status"`
	Version           uint64                `json:"version"`
	RequiredApprovals int                   `json:"requiredApprovals"`
}

type requestResponse struct {
	Outcome   string             `json:"commitOutcome"`
	CommandID identity.CommandID `json:"commandID,omitempty"`
	Grant     *requestedGrant    `json:"grant,omitempty"`
	Error     string             `json:"error,omitempty"`
}

func (h requestHandler) writeRequest(ctx context.Context, w http.ResponseWriter, input impersonationpg.KeyedRequestInput, actor identity.UserID, result identity.CommandResult, err error) {
	if ctx.Err() != nil && err == nil {
		err = ctx.Err()
	}
	out, status := requestFailure("unavailable"), http.StatusServiceUnavailable
	if validRequestReceipt(result, input, actor) {
		out.CommandID, out.Outcome = result.Binding.CommandID, commitOutcome(result.Outcome)
		switch {
		case err != nil:
			status, out.Error = transportError(err)
		case result.Outcome == identity.CommitOutcomeCommitted:
			out.Grant = &requestedGrant{GrantID: impersonation.GrantID(result.Binding.RecordID), Status: impersonation.StatusPendingApproval,
				Version: 1, RequiredApprovals: h.requiredApprovals}
			status, out.Error = http.StatusOK, ""
		case result.Outcome == identity.CommitOutcomeNotCommitted || result.Outcome == identity.CommitOutcomeConflict || result.Outcome == identity.CommitOutcomeInProgress:
			status, out.Error = http.StatusConflict, "conflict"
		}
	} else if err != nil && result.Outcome == identity.CommitOutcomeInvalid {
		status, out.Error = transportError(err)
	}
	writeJSON(w, status, out)
}

func validRequestReceipt(result identity.CommandResult, input impersonationpg.KeyedRequestInput, actor identity.UserID) bool {
	b := result.Binding
	if result.Validate() != nil || b.ValidateFor(requestOperation) != nil || result.Feature == nil || result.Feature.Operation != requestOperation ||
		b.TenantID != input.Authentication.Tenant || b.UserID != input.Target || b.ActorKind != authorization.SubjectUser ||
		identity.UserID(b.ActorID) != actor || b.UserID == actor || b.CorrelationID != string(b.CommandID) || b.RecordID != string(b.CommandID) {
		return false
	}
	return result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion == 0 && result.Feature.AfterVersion == 1
}

func requestFailure(code string) requestResponse {
	return requestResponse{Outcome: "none", Error: code}
}
