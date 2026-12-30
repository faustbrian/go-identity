package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const (
	privacyExportRequestOperation = "identity.privacy-export.request"
	privacyExportRequestPath      = "/v1/privacy-export/request"
)

// PrivacyExportRequestInput borrows original browser credentials for one native
// invocation. Scope and ExportFormat are the closed V1 domain intent. Password
// is transport input only, never intent, a replay fingerprint or proof.
// Network and tenant come from trusted host resolution. Cookie and Source retain
// the same original credential for the separate password and session owners.
// Do not retain, log, serialize or persist this input. HTTP destroys Password
// when the request ends; the native callback must not destroy or retain it.
type PrivacyExportRequestInput struct {
	Source              session.GetRequest
	Cookie              authentication.BearerCredential
	CSRF                session.CSRFToken
	Origin              string
	Network             identityhttp.NetworkFacts
	Key                 identity.IdempotencyKey
	Scope, ExportFormat string
	Password            primitive.Secret
}

// Format prevents diagnostics from traversing borrowed credentials.
func (PrivacyExportRequestInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.PrivacyExportRequestInput(redacted)")
}

// LogValue returns no credentials, request key or subject metadata.
func (PrivacyExportRequestInput) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.PrivacyExportRequestInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (PrivacyExportRequestInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text or map-key serialization.
func (PrivacyExportRequestInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyExportRequestConfig selects only the ordinary fresh password-browser
// profile. Request must authenticate the original cookie and stored CSRF,
// synchronously admit the verified subject exactly once, and honor refusal
// before keyed preparation, password work or export work. For a previously
// admitted key it must recover that exact original command before issuing any
// replacement proof. New admission derives opaque native intent, calls existing
// CookieVerificationWorkflow.VerifyPrivacyExport and passes its original proof
// in-process only to the same native request owner. No callback may accept client
// versions, prepared authority, a generic password proof or a replacement key.
// Dependencies are borrowed, concurrency-safe and bounded; they outlive calls.
type PrivacyExportRequestConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	MaximumDuration time.Duration
	Request         func(context.Context, PrivacyExportRequestInput, PrivacyExportStatusAdmit) (identity.PrivacyExportResult, error)
}

type privacyExportRequestIngress struct {
	facts identityhttp.NetworkFacts
	input PrivacyExportRequestInput
}

type privacyExportRequestAttempt struct{ password primitive.Secret }
type privacyExportRequestAttemptKey struct{}

// NewPrivacyExportRequestOperation constructs the optional canonical POST. It
// performs no IO, proof issuance, key preparation or export work. Selection must
// supply the real composed native owner; this transport cannot establish commit,
// snapshot or recovery authority. Every response is credential-free/no-store.
func NewPrivacyExportRequestOperation(c PrivacyExportRequestConfig) (identityhttp.OperationDescriptor, error) {
	var zero identityhttp.OperationDescriptor
	if c.Request == nil || !c.Rate.Configured() || !strings.HasPrefix(string(c.Origin), "https://") {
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
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return zero, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return zero, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[privacyExportRequestIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: privacyExportRequestCustody(func(r *http.Request) (privacyExportRequestIngress, error) {
			return decodePrivacyExportRequest(r, c.Origin, cookie.Name, network, decoder, csrf)
		}),
		Authenticate: func(_ *http.Request, in privacyExportRequestIngress) (privacyExportRequestIngress, error) {
			return in, nil
		},
		Admit: func(r *http.Request, in privacyExportRequestIngress) error {
			out, err := c.Rate.AdmitPrivacyExportIP(r.Context(), in.facts, privacyExportRequestOperation)
			return privacyDownloadRateResult(out, err)
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectPrivacyExportStatus(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in privacyExportRequestIngress) {
			handlePrivacyExportRequest(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return zero, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: privacyExportRequestOperation,
		Handler:                &protectedPipeline{pipeline: pipeline, serve: servePrivacyExportRequest},
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: 16 << 10,
	})
	if err == nil {
		op.Wire = privacyExportRequestWire(cookie.Name, c.Network.Limits.MaximumDecodedBytes)
	}
	return op, err
}

// privacyExportRequestCustody hands each decoded password to its request's
// custody attempt, which destroys it when the request ends. A request
// without an attempt has no custody, so its password is destroyed at once.
func privacyExportRequestCustody(decode func(*http.Request) (privacyExportRequestIngress, error)) func(*http.Request) (privacyExportRequestIngress, error) {
	return func(r *http.Request) (privacyExportRequestIngress, error) {
		in, err := decode(r)
		if err != nil {
			return in, err
		}
		attempt, ok := r.Context().Value(privacyExportRequestAttemptKey{}).(*privacyExportRequestAttempt)
		if !ok {
			in.input.Password.Destroy()
			return privacyExportRequestIngress{}, identityhttp.ErrUnavailable
		}
		attempt.password = in.input.Password
		return in, nil
	}
}

func servePrivacyExportRequest(pipeline http.Handler, w http.ResponseWriter, r *http.Request) {
	attempt := &privacyExportRequestAttempt{}
	defer func() { attempt.password.Destroy() }()
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), privacyExportRequestAttemptKey{}, attempt))
	}
	serveSessionCookies(pipeline, w, r, func() []string { return nil })
}

func decodePrivacyExportRequest(r *http.Request, origin identityhttp.Origin, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (privacyExportRequestIngress, error) {
	var zero privacyExportRequestIngress
	if r == nil || r.URL == nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != privacyExportRequestPath || r.URL.EscapedPath() != privacyExportRequestPath {
		return zero, getFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, getFailure{status: 405, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(origin) || facts.Scheme() != "https" {
		return zero, getFailure{status: 421, code: "misdirected_request"}
	}
	key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil || !present {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	wire, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !present {
		return zero, session.ErrUnauthenticated
	}
	token, err := session.ParseToken(wire.Token())
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	synchronizer, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, getFailure{status: 403, code: "origin_or_csrf_denied"}
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	var scope, format, password string
	if err != nil || len(r.Trailer) != 0 || len(fields) != 3 ||
		json.Unmarshal(fields["scope"], &scope) != nil || scope != "subject" ||
		json.Unmarshal(fields["format"], &format) != nil || format != "identity-portable-json-v1" ||
		json.Unmarshal(fields["password"], &password) != nil || len(password) == 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	// This wire-only credential uses the incumbent password.Secret custody.
	// The bounded shared decoder owns its byte ceiling; it is not domain intent.
	raw := []byte(password)
	secret, err := primitive.NewSecret(raw)
	clear(raw)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	return privacyExportRequestIngress{facts: facts, input: PrivacyExportRequestInput{
		Source: session.GetRequest{TenantID: facts.TenantID(), Credential: credential}, Cookie: wire,
		CSRF: synchronizer, Origin: facts.Origin(), Network: facts, Key: key, Scope: scope, ExportFormat: format, Password: secret,
	}}, nil
}

type privacyExportRequestResponse struct {
	CommandID     identity.CommandID           `json:"commandID,omitempty"`
	CommitOutcome string                       `json:"commitOutcome"`
	JobID         identity.PrivacyExportJobID  `json:"jobID,omitempty"`
	Status        identity.PrivacyExportStatus `json:"status,omitempty"`
	Error         string                       `json:"error,omitempty"`
}

func handlePrivacyExportRequest(w http.ResponseWriter, ctx context.Context, c PrivacyExportRequestConfig, in privacyExportRequestIngress) {
	calls := 0
	var admissionErr error
	out, err := c.Request(ctx, in.input, func(ctx context.Context, tenant identity.TenantID, user identity.UserID) error {
		calls++
		if calls != 1 || tenant != in.facts.TenantID() {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		decision, err := c.Rate.AdmitPrivacyExportSubject(ctx, in.facts, identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportRequestOperation, UserID: user})
		admissionErr = privacyDownloadRateResult(decision, err)
		return admissionErr
	})
	result, valid := projectPrivacyExportRequestObservation(out)
	err = privacyDownloadResponseError(ctx, err, admissionErr, calls)
	if !valid {
		result = privacyExportRequestResponse{CommitOutcome: "none"}
		err = identityhttp.ErrUnavailable
	}
	if err == nil {
		_, jobErr := identity.ParsePrivacyExportJobID(string(out.ExportID))
		if out.CommitOutcome != identity.CommitOutcomeCommitted || jobErr != nil || out.Status != identity.PrivacyExportQueued {
			err = identityhttp.ErrUnavailable
		} else {
			result.JobID, result.Status = out.ExportID, out.Status
		}
	}
	status := http.StatusOK
	if err != nil {
		status, result.Error = privacyExportRequestFailure(err)
		result.JobID, result.Status = "", ""
		var failure getFailure
		if errors.As(err, &failure) && failure.retry > 0 {
			refreshRetryAfter(w, failure.retry)
		}
	}
	wire, marshalErr := json.Marshal(result)
	if marshalErr != nil {
		rejectPrivacyExportStatus(w, identityhttp.ErrUnavailable)
		return
	}
	privacyDownloadHeaders(w)
	response(w, status, string(wire))
}

func projectPrivacyExportRequestObservation(out identity.PrivacyExportResult) (privacyExportRequestResponse, bool) {
	result := privacyExportRequestResponse{CommandID: out.CommandID}
	switch out.CommitOutcome {
	case identity.CommitOutcomeInvalid:
		result.CommitOutcome = "none"
	case identity.CommitOutcomeNotCommitted:
		result.CommitOutcome = "not_committed"
	case identity.CommitOutcomeCommitted:
		result.CommitOutcome = "committed"
	case identity.CommitOutcomeUnknown:
		result.CommitOutcome = "unknown"
	case identity.CommitOutcomeConflict:
		result.CommitOutcome = "conflict"
	case identity.CommitOutcomeInProgress:
		result.CommitOutcome = "in_progress"
	default:
		return privacyExportRequestResponse{}, false
	}
	if out.CommandID != "" {
		if _, err := identity.ParseCommandID(string(out.CommandID)); err != nil {
			return privacyExportRequestResponse{}, false
		}
	} else if out.CommitOutcome == identity.CommitOutcomeCommitted || out.CommitOutcome == identity.CommitOutcomeUnknown || out.CommitOutcome == identity.CommitOutcomeInProgress {
		return privacyExportRequestResponse{}, false
	}
	return result, true
}

func privacyExportRequestFailure(err error) (int, string) {
	var failure getFailure
	var conflict identity.ConflictError
	var unknown identity.UnknownCommitError
	var forbidden identity.ForbiddenError
	var unauthenticated identity.UnauthenticatedError
	var invalid identity.InvalidInputError
	switch {
	case errors.As(err, &failure):
		return failure.status, failure.code
	case errors.As(err, &conflict):
		return http.StatusConflict, "conflict"
	case errors.As(err, &unknown):
		return http.StatusServiceUnavailable, "unknown_commit"
	case errors.As(err, &forbidden):
		return http.StatusForbidden, "forbidden"
	case errors.Is(err, session.ErrUnauthenticated), errors.As(err, &unauthenticated):
		return http.StatusUnauthorized, "unauthenticated"
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.As(err, &invalid):
		return http.StatusBadRequest, "invalid_request"
	default:
		return http.StatusServiceUnavailable, "unavailable"
	}
}
