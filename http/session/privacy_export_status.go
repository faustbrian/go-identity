package sessionhttp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	privacyExportStatusOperation = "identity.privacy-export.status"
	privacyExportStatusPath      = "/v1/privacy-export/status"
	privacyExportStatusMaxBytes  = 64 << 10
)

// PrivacyExportStatusConfig explicitly selects the owner-only HTTPS read.
// The native Read and shared limiter are borrowed, concurrency-safe and must
// outlive requests. Call Read admission synchronously once for the verified
// subject and honor a refusal before observing the export.
type PrivacyExportStatusConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	MaximumDuration time.Duration
	Read            func(context.Context, PrivacyExportStatusInput, PrivacyExportStatusAdmit) (identity.PrivacyExportStatusResult, error)
}

// PrivacyExportStatusAdmit charges the exact authenticated subject, not a
// caller-selected user or a capability grant.
type PrivacyExportStatusAdmit func(context.Context, identity.TenantID, identity.UserID) error

// PrivacyExportStatusInput borrows the original cookie and resolved origin.
// JobID is the only request-selected scope; the native owner derives the user.
type PrivacyExportStatusInput struct {
	Source session.GetRequest
	Origin string
	JobID  identity.PrivacyExportJobID
}

// MarshalJSON prevents serialization of borrowed credentials.
func (PrivacyExportStatusInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type privacyExportStatusIngress struct {
	facts identityhttp.NetworkFacts
	input PrivacyExportStatusInput
}

// NewPrivacyExportStatusOperation constructs the canonical optional status
// GET. A same-origin navigation does not need an Origin header; an explicit
// Origin must match. GET never consumes CSRF, a capability or a retry key.
func NewPrivacyExportStatusOperation(c PrivacyExportStatusConfig) (identityhttp.OperationDescriptor, error) {
	var zero identityhttp.OperationDescriptor
	if c.Read == nil || !c.Rate.Configured() || !strings.HasPrefix(string(c.Origin), "https://") {
		return zero, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return zero, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return zero, err
	}
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{
		Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny,
	})
	if err != nil {
		return zero, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[privacyExportStatusIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (privacyExportStatusIngress, error) {
			return decodePrivacyExportStatus(r, c.Origin, cookie.Name, network, decoder, guard)
		},
		Authenticate: func(_ *http.Request, in privacyExportStatusIngress) (privacyExportStatusIngress, error) {
			return in, nil
		},
		Admit: func(r *http.Request, in privacyExportStatusIngress) error {
			decision, err := c.Rate.AdmitPrivacyExportIP(r.Context(), in.facts, privacyExportStatusOperation)
			return privacyDownloadRateResult(decision, err)
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectPrivacyExportStatus(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in privacyExportStatusIngress) {
			handlePrivacyExportStatus(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return zero, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: privacyExportStatusOperation, Handler: pipeline,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: privacyExportStatusMaxBytes,
	})
	if err != nil {
		return zero, err
	}
	op.Wire = privacyExportStatusWire(cookie.Name)
	return op, nil
}

func decodePrivacyExportStatus(r *http.Request, origin identityhttp.Origin, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, guard *identityhttp.OriginGuard) (privacyExportStatusIngress, error) {
	var in privacyExportStatusIngress
	if r.URL.Path != privacyExportStatusPath || r.URL.EscapedPath() != privacyExportStatusPath {
		return in, getFailure{status: http.StatusNotFound, code: "not_found"}
	}
	if r.Method != http.MethodGet {
		return in, getFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed", allow: http.MethodGet}
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || (r.Body != nil && r.Body != http.NoBody) || len(r.Trailer) != 0 {
		return in, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(origin) {
		return in, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Origin") {
			if _, err := guard.CheckBound(r, origin); err != nil {
				return in, getFailure{status: http.StatusForbidden, code: "origin_denied"}
			}
			break
		}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	values, err := decoder.Query(r)
	if err != nil || len(values) != 1 {
		return in, identityhttp.ErrInvalidInput
	}
	job, err := identity.ParsePrivacyExportJobID(values.Get("jobID"))
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	wire, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	if !present {
		return in, session.ErrUnauthenticated
	}
	token, err := session.ParseToken(wire.Token())
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	in.facts = facts
	in.input = PrivacyExportStatusInput{
		Source: session.GetRequest{TenantID: facts.TenantID(), Credential: credential}, Origin: facts.Origin(), JobID: job,
	}
	return in, nil
}

func handlePrivacyExportStatus(w http.ResponseWriter, ctx context.Context, c PrivacyExportStatusConfig, in privacyExportStatusIngress) {
	calls := 0
	var admissionErr error
	out, err := c.Read(ctx, in.input, func(ctx context.Context, tenant identity.TenantID, user identity.UserID) error {
		calls++
		if calls != 1 || tenant != in.facts.TenantID() {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		decision, err := c.Rate.AdmitPrivacyExportSubject(ctx, in.facts, identityhttp.PrivacyExportSecretRateRequest{
			OperationID: privacyExportStatusOperation, UserID: user,
		})
		admissionErr = privacyDownloadRateResult(decision, err)
		return admissionErr
	})
	if err = privacyDownloadResponseError(ctx, err, admissionErr, calls); err != nil {
		rejectPrivacyExportStatus(w, err)
		return
	}
	if out.ExportID != in.input.JobID || out.Validate() != nil {
		rejectPrivacyExportStatus(w, identityhttp.ErrUnavailable)
		return
	}
	wire, err := json.Marshal(projectPrivacyExportStatus(out))
	if err != nil || len(wire)+1 > privacyExportStatusMaxBytes || ctx.Err() != nil {
		rejectPrivacyExportStatus(w, identityhttp.ErrUnavailable)
		return
	}
	privacyDownloadHeaders(w)
	response(w, http.StatusOK, string(wire))
}

type privacyExportContributorWire struct {
	Owner          string                     `json:"owner"`
	Status         identity.ContributorStatus `json:"status"`
	Digest         string                     `json:"digest"`
	OmissionReason string                     `json:"omissionReason,omitempty"`
}

type privacyExportErasureWire struct {
	OperationID            identity.CommandID `json:"operationID"`
	Generation             uint64             `json:"generation"`
	ReconciliationRequired bool               `json:"reconciliationRequired"`
}

type privacyExportStatusResponse struct {
	Status           identity.PrivacyExportStatus        `json:"status"`
	Version          uint64                              `json:"version"`
	ObjectState      string                              `json:"objectState,omitempty"`
	Contributors     []privacyExportContributorWire      `json:"contributors"`
	ExpiresAt        *time.Time                          `json:"expiresAt,omitempty"`
	ErasureStatus    identity.PrivacyExportErasureStatus `json:"erasureStatus"`
	ErasureOperation *privacyExportErasureWire           `json:"erasureOperation,omitempty"`
}

func projectPrivacyExportStatus(out identity.PrivacyExportStatusResult) privacyExportStatusResponse {
	wire := privacyExportStatusResponse{
		Status: out.Status, Version: out.Version, ObjectState: out.ObjectState, ErasureStatus: out.ErasureStatus,
		Contributors: make([]privacyExportContributorWire, 0, len(out.Contributors)),
	}
	for _, c := range out.Contributors {
		wire.Contributors = append(wire.Contributors, privacyExportContributorWire{
			Owner: c.Owner, Status: c.Status, Digest: hex.EncodeToString(c.Digest[:]), OmissionReason: c.OmissionReason,
		})
	}
	if !out.ExpiresAt.IsZero() {
		wire.ExpiresAt = &out.ExpiresAt
	}
	if e := out.ErasureOperation; e != nil {
		wire.ErasureOperation = &privacyExportErasureWire{
			OperationID: e.OperationID, Generation: e.Generation, ReconciliationRequired: e.ReconciliationRequired,
		}
	}
	return wire
}

func rejectPrivacyExportStatus(w http.ResponseWriter, err error) {
	var failure getFailure
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var unauthenticated identity.UnauthenticatedError
	switch {
	case errors.As(err, &failure):
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.As(err, &invalid):
		failure = getFailure{status: http.StatusBadRequest, code: "invalid_request"}
	case errors.Is(err, session.ErrUnauthenticated), errors.As(err, &unauthenticated):
		failure = getFailure{status: http.StatusUnauthorized, code: "unauthenticated"}
	case errors.As(err, &forbidden):
		failure = getFailure{status: http.StatusForbidden, code: "forbidden"}
	default:
		failure = getFailure{status: http.StatusServiceUnavailable, code: "unavailable"}
	}
	if failure.allow != "" {
		w.Header().Set("Allow", failure.allow)
	}
	if failure.retry > 0 {
		refreshRetryAfter(w, failure.retry)
	}
	privacyDownloadHeaders(w)
	response(w, failure.status, `{"error":"`+failure.code+`"}`)
}
