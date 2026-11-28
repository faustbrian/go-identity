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

const approvePath = "/v1/impersonation/approve"

var approveOperation = identity.FeatureOperation{
	Owner: "identity/impersonation", OperationID: "identity.impersonation.approve",
	SchemaID: "impersonation-approve", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
}

// ApproveService authenticates the original ordinary session, checks its
// stored synchronizer and authorizes the exact grant before calling admission
// once. Admission is synchronous and must succeed before reading or creating
// a request-key mapping. The native journal owns effects and original receipts.
type ApproveService interface {
	RequiredApprovals() int
	ApproveWithAdmission(context.Context, impersonationpg.KeyedApprovalInput, func(context.Context, identity.UserID) error) (identity.CommandResult, error)
}

// ApproveRate is the configured shared administrative quota. Successful
// admission has no retry hint; only audited ErrRateLimited decisions carry
// whole seconds in 1..60. The owner supports concurrent bounded calls.
type ApproveRate interface {
	Configured() bool
	AdmitImpersonationApprove(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// ApproveConfig selects mapped HTTPS tenant ingress, the original ordinary
// cookie and synchronizer, and the native approval and shared quota owners.
type ApproveConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             ApproveService
	Rate               ApproveRate
	MaximumDuration    time.Duration
}

// NewApproveFeature selects only keyed grant approval for one explicit 1..32
// approval profile. Each exact original decision projects its own pending or
// approved ordinal, never a later grant state, activation, or credentials.
func NewApproveFeature(c ApproveConfig, requiredApprovals int) (identityhttp.Feature, error) {
	if requiredApprovals < 1 || requiredApprovals > 32 || missingOwner(c.Native) || missingOwner(c.Rate) || !c.Rate.Configured() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if c.Native.RequiredApprovals() != requiredApprovals {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	ingress, err := newCookieIngress(c.Network, c.TrustedOrigins, c.OriginalCookieName, c.MaximumDuration)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h := approveHandler{cookieIngress: ingress, native: c.Native, rate: c.Rate, requiredApprovals: requiredApprovals}
	op, err := canonicalCookieOperation(approveOperation.OperationID, h)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = approveWire(ingress.parentCookie, requiredApprovals)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/impersonation", Operations: []identityhttp.OperationDescriptor{op}})
}

type approveHandler struct {
	cookieIngress
	native            ApproveService
	rate              ApproveRate
	requiredApprovals int
}

func (h approveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeJSON(w, http.StatusBadRequest, approveFailure("invalid_request"))
		return
	}
	if r.URL.Path != approvePath || r.URL.EscapedPath() != approvePath {
		writeJSON(w, http.StatusNotFound, approveFailure("not_found"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, approveFailure("method_not_allowed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decodeApproval(r.WithContext(ctx))
	if err != nil {
		status, code := transportError(err)
		writeJSON(w, status, approveFailure(code))
		return
	}
	if err := ctx.Err(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, approveFailure("unavailable"))
		return
	}
	var attempted bool
	var actor identity.UserID
	var retry time.Duration
	var admissionErr error
	result, err := h.native.ApproveWithAdmission(ctx, input, func(bounded context.Context, authenticated identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !validQuorumUser(authenticated) {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		attempted, actor = true, authenticated
		retry, admissionErr = h.rate.AdmitImpersonationApprove(bounded, facts, actor)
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
		writeJSON(w, http.StatusTooManyRequests, approveFailure("rate_limited"))
	case admissionErr != nil:
		writeJSON(w, http.StatusServiceUnavailable, approveFailure("unavailable"))
	case !attempted:
		// Native authentication and grant authorization can reject before quota;
		// an unadmitted result never discloses command correlation.
		status, code := http.StatusServiceUnavailable, "unavailable"
		if err != nil && result.Outcome == identity.CommitOutcomeInvalid {
			status, code = transportError(err)
		}
		writeJSON(w, status, approveFailure(code))
	default:
		h.writeApproval(ctx, w, input, actor, result, err)
	}
}

func (h approveHandler) decodeApproval(r *http.Request) (impersonationpg.KeyedApprovalInput, identityhttp.NetworkFacts, error) {
	var input impersonationpg.KeyedApprovalInput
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
	var grantID, reason string
	var expected uint64
	if len(fields) != 3 || json.Unmarshal(fields["grantID"], &grantID) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
		json.Unmarshal(fields["expectedVersion"], &expected) != nil || expected < 1 || expected > uint64(h.requiredApprovals) {
		return input, empty, identityhttp.DecodeError{}
	}
	grant, err := identity.ParseCommandID(grantID)
	if err != nil {
		return input, empty, identityhttp.DecodeError{}
	}
	private, err := impersonation.NewReason(reason)
	if err != nil {
		return input, empty, err
	}
	csrf, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	return impersonationpg.KeyedApprovalInput{
		Authentication: impersonationpg.Authentication{Tenant: facts.TenantID(), Bearer: ordinary, CSRF: csrf},
		GrantID:        impersonation.GrantID(grant), ExpectedVersion: expected, Reason: private,
		Network: facts.ClientIP().String(), Key: key,
	}, facts, nil
}

type approvalGrant struct {
	GrantID           impersonation.GrantID `json:"grantID"`
	Status            impersonation.Status  `json:"status"`
	Version           uint64                `json:"version"`
	RequiredApprovals int                   `json:"requiredApprovals"`
}

type approveResponse struct {
	Outcome   string             `json:"commitOutcome"`
	CommandID identity.CommandID `json:"commandID,omitempty"`
	Grant     *approvalGrant     `json:"grant,omitempty"`
	Error     string             `json:"error,omitempty"`
}

func (h approveHandler) writeApproval(ctx context.Context, w http.ResponseWriter, input impersonationpg.KeyedApprovalInput, actor identity.UserID, result identity.CommandResult, err error) {
	if ctx.Err() != nil && err == nil {
		err = ctx.Err()
	}
	out, status := approveFailure("unavailable"), http.StatusServiceUnavailable
	if validApprovalReceipt(result, input, actor) {
		out.CommandID, out.Outcome = result.Binding.CommandID, commitOutcome(result.Outcome)
		switch {
		case err != nil:
			status, out.Error = transportError(err)
		case result.Outcome == identity.CommitOutcomeCommitted:
			grantStatus := impersonation.StatusPendingApproval
			if input.ExpectedVersion == uint64(h.requiredApprovals) {
				grantStatus = impersonation.StatusApproved
			}
			out.Grant = &approvalGrant{GrantID: input.GrantID, Status: grantStatus, Version: result.Feature.AfterVersion, RequiredApprovals: h.requiredApprovals}
			status, out.Error = http.StatusOK, ""
		case result.Outcome == identity.CommitOutcomeNotCommitted || result.Outcome == identity.CommitOutcomeConflict || result.Outcome == identity.CommitOutcomeInProgress:
			status, out.Error = http.StatusConflict, "conflict"
		}
	} else if err != nil && result.Outcome == identity.CommitOutcomeInvalid {
		status, out.Error = transportError(err)
	}
	writeJSON(w, status, out)
}

func validApprovalReceipt(result identity.CommandResult, input impersonationpg.KeyedApprovalInput, actor identity.UserID) bool {
	return result.Binding.RecordID == string(input.GrantID) && identity.UserID(result.Binding.ActorID) == actor &&
		validCookieReceipt(result, approveOperation, input.Authentication.Tenant, input.ExpectedVersion)
}

func approveFailure(code string) approveResponse {
	return approveResponse{Outcome: "none", Error: code}
}
