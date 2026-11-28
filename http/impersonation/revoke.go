package impersonationhttp

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
)

const revokePath = "/v1/impersonation/revoke"

var revokeOperation = identity.FeatureOperation{
	Owner: "identity/impersonation", OperationID: "identity.impersonation.revoke",
	SchemaID: "impersonation-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
}

// RevokeService authenticates the original session and authorizes the exact
// grant in PrepareRevoke without mutation. Execute owns the atomic revocation
// and protected effects; it never relies on the HTTP quota for authorization.
type RevokeService interface {
	PrepareRevoke(context.Context, impersonationpg.RevokeInput) (impersonationpg.PreparedCommand, error)
	Execute(context.Context, impersonationpg.PreparedCommand) (identity.CommandResult, error)
}

// RevokeRate is the configured shared administrative quota, with the same
// admission and audited retry contract as DenyRate, for revoke only.
type RevokeRate interface {
	Configured() bool
	AdmitImpersonationRevoke(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

type RevokeConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             RevokeService
	Rate               RevokeRate
	MaximumDuration    time.Duration
}

// NewRevokeFeature selects only the HTTPS revocation route for fixed-one
// approvals. Use the configurable variant for grants with a larger quorum.
func NewRevokeFeature(c RevokeConfig) (identityhttp.Feature, error) {
	return newRevokeFeature(c, 3)
}

// NewConfigurableRevokeFeature selects revoke for a native 2..32 reviewer
// profile. The latest admitted predecessor is that profile's active version.
func NewConfigurableRevokeFeature(c RevokeConfig, requiredApprovals int) (identityhttp.Feature, error) {
	if requiredApprovals < 2 || requiredApprovals > 32 {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newRevokeFeature(c, uint64(requiredApprovals)+2)
}

func newRevokeFeature(c RevokeConfig, maximumVersion uint64) (identityhttp.Feature, error) {
	ingress, err := newCookieIngress(c.Network, c.TrustedOrigins, c.OriginalCookieName, c.MaximumDuration)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	if missingOwner(c.Native) || missingOwner(c.Rate) || !c.Rate.Configured() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	h := revokeHandler{cookieIngress: ingress, native: c.Native, rate: c.Rate, maximumVersion: maximumVersion}
	op, err := canonicalCookieOperation(revokeOperation.OperationID, h)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = revokeWire(ingress.parentCookie, maximumVersion)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/impersonation", Operations: []identityhttp.OperationDescriptor{op}})
}

type revokeHandler struct {
	cookieIngress
	native         RevokeService
	rate           RevokeRate
	maximumVersion uint64
}

func (h revokeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeJSON(w, http.StatusBadRequest, revokeFailure("invalid_request"))
		return
	}
	if r.URL.Path != revokePath || r.URL.EscapedPath() != revokePath {
		writeJSON(w, http.StatusNotFound, revokeFailure("not_found"))
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, revokeFailure("method_not_allowed"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	if err := h.revoke(w, r.WithContext(ctx)); err != nil {
		status, code := transportError(err)
		writeJSON(w, status, revokeFailure(code))
	}
}

func (h revokeHandler) revoke(w http.ResponseWriter, r *http.Request) error {
	intent, facts, err := h.decodeTerminalIntent(r, h.maximumVersion)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return err
	}
	prepared, err := h.native.PrepareRevoke(ctx, impersonationpg.RevokeInput(intent))
	if err != nil {
		return err
	}
	binding, err := prepared.Binding()
	if err != nil || !validRevocationBinding(binding, intent) {
		return identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	retry, err := h.rate.AdmitImpersonationRevoke(ctx, facts, identity.UserID(binding.ActorID))
	if err := ctx.Err(); err != nil {
		return err
	}
	if errors.Is(err, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		writeJSON(w, http.StatusTooManyRequests, revokeFailure("rate_limited"))
		return nil
	}
	if err != nil || retry != 0 {
		return identity.UnavailableError{}
	}
	result, err := h.native.Execute(ctx, prepared)
	writeRevocation(ctx, w, binding, result, err, intent.ExpectedVersion)
	return nil
}

func validRevocationBinding(b identity.CommandBinding, intent terminalCookieIntent) bool {
	return b.CommandID == intent.CommandID && b.CorrelationID == string(intent.CommandID) &&
		b.TenantID == intent.Authentication.Tenant && b.RecordID == string(intent.GrantID) &&
		b.ActorKind == authorization.SubjectUser && identity.UserID(b.ActorID) != b.UserID &&
		b.ValidateFor(revokeOperation) == nil
}

type revokedGrant struct {
	GrantID impersonation.GrantID `json:"grantID"`
	Status  impersonation.Status  `json:"status"`
	Version uint64                `json:"version"`
}

type revokeResponse struct {
	Outcome   string             `json:"commitOutcome"`
	CommandID identity.CommandID `json:"commandID,omitempty"`
	Grant     *revokedGrant      `json:"grant,omitempty"`
	Error     string             `json:"error,omitempty"`
}

func writeRevocation(ctx context.Context, w http.ResponseWriter, binding identity.CommandBinding, result identity.CommandResult, err error, before uint64) {
	if ctx.Err() != nil && err == nil {
		err = ctx.Err()
	}
	out := revokeFailure("unavailable")
	status := http.StatusServiceUnavailable
	switch {
	case result.Binding == binding && validCookieReceipt(result, revokeOperation, binding.TenantID, before):
		out.CommandID, out.Outcome = binding.CommandID, commitOutcome(result.Outcome)
		switch {
		case err != nil:
			status, out.Error = transportError(err)
		case result.Outcome == identity.CommitOutcomeCommitted:
			// Only a confirmed, exactly bound terminal receipt can describe a
			// revoked grant. Do not reread under a different permission.
			out.Grant = &revokedGrant{GrantID: impersonation.GrantID(binding.RecordID), Status: impersonation.StatusRevoked, Version: result.Feature.AfterVersion}
			status, out.Error = http.StatusOK, ""
		case result.Outcome == identity.CommitOutcomeConflict || result.Outcome == identity.CommitOutcomeInProgress || result.Outcome == identity.CommitOutcomeNotCommitted:
			status, out.Error = http.StatusConflict, "conflict"
		}
	case err != nil && result.Outcome == identity.CommitOutcomeInvalid:
		status, out.Error = transportError(err)
	}
	writeJSON(w, status, out)
}

func revokeFailure(code string) revokeResponse { return revokeResponse{Outcome: "none", Error: code} }
