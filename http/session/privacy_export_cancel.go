package sessionhttp

import (
	"context"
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
	privacyExportCancelOperation = "identity.privacy-export.cancel"
	privacyExportCancelPath      = "/v1/privacy-export/cancel"
)

// PrivacyExportCancelConfig explicitly selects the owner-only POST. Cancel
// must use the original cookie and stored synchronizer, admit the verified
// subject synchronously once before mutation, and return only durable results.
type PrivacyExportCancelConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	MaximumDuration time.Duration
	Cancel          func(context.Context, PrivacyExportCancelInput, PrivacyExportStatusAdmit) (identity.PrivacyExportCancelResult, error)
}

// PrivacyExportCancelInput borrows browser credentials. The native owner
// derives the subject and admits the original synchronizer under primary locks.
type PrivacyExportCancelInput struct {
	Source session.GetRequest
	CSRF   session.CSRFToken
	Origin string
	Intent identity.PrivacyExportCancelRequest
}

// MarshalJSON prevents serialization of borrowed credentials.
func (PrivacyExportCancelInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type privacyExportCancelIngress struct {
	facts identityhttp.NetworkFacts
	input PrivacyExportCancelInput
}

// NewPrivacyExportCancelOperation constructs the optional keyless repeatable
// route. Acknowledged download denial does not prove that archives were erased.
func NewPrivacyExportCancelOperation(c PrivacyExportCancelConfig) (identityhttp.OperationDescriptor, error) {
	var zero identityhttp.OperationDescriptor
	if c.Cancel == nil || !c.Rate.Configured() || !strings.HasPrefix(string(c.Origin), "https://") {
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
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return zero, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[privacyExportCancelIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (privacyExportCancelIngress, error) {
			return decodePrivacyExportCancel(r, c.Origin, cookie.Name, network, decoder, csrf)
		},
		Authenticate: func(_ *http.Request, in privacyExportCancelIngress) (privacyExportCancelIngress, error) {
			return in, nil
		},
		Admit: func(r *http.Request, in privacyExportCancelIngress) error {
			decision, err := c.Rate.AdmitPrivacyExportIP(r.Context(), in.facts, privacyExportCancelOperation)
			return privacyDownloadRateResult(decision, err)
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectPrivacyExportCancellation(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in privacyExportCancelIngress) {
			handlePrivacyExportCancel(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return zero, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: privacyExportCancelOperation, Handler: pipeline,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: 16 << 10,
	})
	if err != nil {
		return zero, err
	}
	op.Wire = privacyExportCancelWire(cookie.Name)
	return op, nil
}

func decodePrivacyExportCancel(r *http.Request, origin identityhttp.Origin, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (privacyExportCancelIngress, error) {
	var in privacyExportCancelIngress
	if r.URL.Path != privacyExportCancelPath || r.URL.EscapedPath() != privacyExportCancelPath {
		return in, getFailure{status: http.StatusNotFound, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return in, getFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return in, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(origin) {
		return in, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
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
	proof, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return in, getFailure{status: http.StatusForbidden, code: "origin_or_csrf_denied"}
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	var intent identity.PrivacyExportCancelRequest
	if err != nil || len(r.Trailer) != 0 || len(fields) != 2 || json.Unmarshal(fields["jobID"], &intent.JobID) != nil ||
		json.Unmarshal(fields["expectedVersion"], &intent.ExpectedVersion) != nil || intent.Validate() != nil {
		return in, identityhttp.ErrInvalidInput
	}
	return privacyExportCancelIngress{
		facts: facts,
		input: PrivacyExportCancelInput{
			Source: session.GetRequest{TenantID: facts.TenantID(), Credential: credential},
			CSRF:   proof, Origin: facts.Origin(), Intent: intent,
		},
	}, nil
}

func handlePrivacyExportCancel(w http.ResponseWriter, ctx context.Context, c PrivacyExportCancelConfig, in privacyExportCancelIngress) {
	calls := 0
	var admissionErr error
	out, err := c.Cancel(ctx, in.input, func(ctx context.Context, tenant identity.TenantID, user identity.UserID) error {
		calls++
		if calls != 1 || tenant != in.facts.TenantID() {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		decision, err := c.Rate.AdmitPrivacyExportSubject(ctx, in.facts, identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportCancelOperation, UserID: user})
		admissionErr = privacyDownloadRateResult(decision, err)
		return admissionErr
	})
	if err = privacyDownloadResponseError(ctx, err, admissionErr, calls); err != nil {
		rejectPrivacyExportCancellation(w, err)
		return
	}
	if out.Validate() != nil {
		rejectPrivacyExportCancellation(w, identityhttp.ErrUnavailable)
		return
	}
	var op *privacyExportErasureWire
	if e := out.ErasureOperation; e != nil {
		op = &privacyExportErasureWire{OperationID: e.OperationID, Generation: e.Generation, ReconciliationRequired: e.ReconciliationRequired}
	}
	wire, err := json.Marshal(struct {
		Status           identity.PrivacyExportStatus        `json:"status"`
		ErasureStatus    identity.PrivacyExportErasureStatus `json:"erasureStatus"`
		ErasureOperation *privacyExportErasureWire           `json:"erasureOperation,omitempty"`
	}{out.Status, out.ErasureStatus, op})
	privacyExportCancelResponseStep()
	if err != nil || ctx.Err() != nil {
		rejectPrivacyExportCancellation(w, identityhttp.ErrUnavailable)
		return
	}
	privacyDownloadHeaders(w)
	response(w, http.StatusOK, string(wire))
}

// privacyExportCancelResponseStep runs just after a cancellation's response is
// encoded and before the request's context is checked again. It does nothing
// in production; tests replace it to end the request inside that window.
var privacyExportCancelResponseStep = func() {}

func rejectPrivacyExportCancellation(w http.ResponseWriter, err error) {
	var conflict identity.ConflictError
	var unknown identity.UnknownCommitError
	switch {
	case errors.As(err, &conflict):
		err = getFailure{status: http.StatusConflict, code: "version_conflict"}
	case errors.As(err, &unknown):
		err = getFailure{status: http.StatusServiceUnavailable, code: "unknown_commit"}
	}
	rejectPrivacyExportStatus(w, err)
}
