package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	transferGenerateOperation = "identity.session.transfer-generate"
	transferConsumeOperation  = "identity.session.transfer-consume"
	transferGeneratePath      = "/v1/session/transfer-generate"
	transferConsumePath       = "/v1/session/transfer-consume"
)

// TransferOperationsConfig opts in to a fixed source and a distinct target
// HTTPS origin. Borrow the native workflow adapters for the lifetime of the
// operations. They must match this same-audience deployment, enforce current
// authority, and return secret custody only on a newly acknowledged commit.
// Neither handler sets cookies, redirects clients, or substitutes other
// credential paths. ProofLimits zero selects capability.DefaultLimits.
type TransferOperationsConfig struct {
	Network                    identityhttp.NetworkConfig
	SourceOrigin, TargetOrigin identityhttp.Origin
	SourceCookie, TargetCookie session.CookiePolicy
	Rate                       *identityhttp.KeyedSecretRateLimiter
	Now                        func() time.Time
	MaximumDuration            time.Duration
	ProofLimits                capability.Limits
	Generate                   func(context.Context, TransferGenerateInput) (TransferGeneration, error)
	Consume                    func(context.Context, TransferConsumeInput) (TransferConsumption, error)
}

// TransferGenerateInput contains the exact source credentials, target flow ID
// and retry key. Tenant, origin and peer address come from trusted ingress.
type TransferGenerateInput struct {
	Source     session.GetRequest
	CSRF       session.CSRFToken
	FlowID     identity.PreAuthTransactionID
	RequestKey identity.IdempotencyKey
	Origin     string
	Network    netip.Addr
}

// MarshalJSON rejects serialization of borrowed source cookies and proofs.
func (TransferGenerateInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// TransferConsumeInput borrows the exact target flow cookie and the separately
// obtained proof. It is not authenticated until the native owner accepts it.
type TransferConsumeInput struct {
	TenantID   identity.TenantID
	FlowID     identity.PreAuthTransactionID
	Cookie     session.Token
	Proof      capability.Proof
	RequestKey identity.IdempotencyKey
	Origin     string
	Network    netip.Addr
}

// MarshalJSON rejects serialization of target cookie and proof custody.
func (TransferConsumeInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// TransferGeneration holds the native outcome and optional first-commit proof.
// An acknowledged replay carries only the native receipt.
type TransferGeneration struct {
	Receipt   identity.CommandResult
	Proof     capability.Proof
	ExpiresAt time.Time
	Replayed  bool
}

// MarshalJSON prevents inadvertent disclosure of proof or private receipt fields.
func (TransferGeneration) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// TransferConsumption holds the native outcome and optional first-commit target
// bearer. An acknowledged replay carries only the native receipt.
type TransferConsumption struct {
	Receipt  identity.CommandResult
	Token    session.Token
	Replayed bool
}

// MarshalJSON prevents inadvertent disclosure of bearer or private receipt fields.
func (TransferConsumption) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

type transferIngress struct {
	facts  identityhttp.NetworkFacts
	flow   identity.PreAuthTransactionID
	key    identity.IdempotencyKey
	cookie session.Token
	// credential is the cookie credential built from cookie at decode.
	credential session.Credential
	csrf       session.CSRFToken
	proof      capability.Proof
}

type transferResponse struct {
	CommitOutcome string             `json:"commitOutcome"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	Error         string             `json:"error,omitempty"`
	Proof         string             `json:"proof,omitempty"`
	ExpiresAt     *time.Time         `json:"expiresAt,omitempty"`
	Token         string             `json:"token,omitempty"`
}

// NewTransferOperations creates the selected transfer pair under identity/session.
// Source generation requires a cookie and stored synchronizer; target redemption
// requires the exact target flow cookie and signed proof. Each requires one
// Idempotency-Key header. A repeated key can recover metadata, not redeliver.
func NewTransferOperations(c TransferOperationsConfig) ([]identityhttp.OperationDescriptor, error) {
	if c.SourceOrigin == c.TargetOrigin || !c.Rate.Configured() || c.Now == nil || c.Generate == nil || c.Consume == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	if c.ProofLimits == (capability.Limits{}) {
		c.ProofLimits = capability.DefaultLimits()
	}
	if _, err := capability.ParseProof("", c.ProofLimits); errors.Is(err, capability.ErrInvalidConfiguration) {
		return nil, identityhttp.ErrInvalidInput
	}
	source, sourceErr := c.SourceCookie.DeletionAttributes()
	target, targetErr := c.TargetCookie.DeletionAttributes()
	if sourceErr != nil || targetErr != nil || target.Name != "__Host-identity_flow" || source.Name == target.Name {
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
	gen, err := transferOperation(c, network, decoder, c.SourceOrigin, source.Name, true)
	if err != nil {
		return nil, err
	}
	consume, err := transferOperation(c, network, decoder, c.TargetOrigin, target.Name, false)
	if err != nil {
		return nil, err
	}
	return []identityhttp.OperationDescriptor{gen, consume}, nil
}

func transferOperation(c TransferOperationsConfig, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origin identityhttp.Origin, cookie string, generate bool) (identityhttp.OperationDescriptor, error) {
	operation, path := transferConsumeOperation, transferConsumePath
	policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
	if generate {
		operation, path = transferGenerateOperation, transferGeneratePath
		policy.Mode, policy.TokenHeader = identityhttp.CSRFSessionState, "X-CSRF-Token"
	}
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[transferIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (transferIngress, error) {
			return decodeTransfer(r, network, decoder, guard, csrf, origin, cookie, path, generate, c.ProofLimits)
		},
		Authenticate: func(_ *http.Request, in transferIngress) (transferIngress, error) {
			// The native command owns credential checks and their transaction
			// fence. Ingress must not authenticate by parsing either credential.
			return in, nil
		},
		Admit: func(r *http.Request, in transferIngress) error {
			admission, err := c.Rate.AdmitSessionTransferIP(r.Context(), in.facts, operation)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admission.RetryAfter}
			}
			if err != nil || !admission.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) {
			sendTransferFailure(w, err)
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in transferIngress) {
			handleTransfer(w, r.Context(), in, c, generate)
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveSessionCookies(pipeline, w, r, func() []string { return nil })
	})
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: operation, Handler: h, CSRF: policy, MaximumSerializedBytes: 4096})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = transferWire(operation, cookie, generate, c.ProofLimits.MaxTokenBytes)
	return op, nil
}

func decodeTransfer(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, guard *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder, origin identityhttp.Origin, cookieName, path string, generate bool, limits capability.Limits) (transferIngress, error) {
	var in transferIngress
	if r.URL.Path != path || r.URL.EscapedPath() != path {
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
	if _, err := guard.CheckBound(r, origin); err != nil {
		return in, getFailure{status: http.StatusForbidden, code: "origin_denied"}
	}
	key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	wire, present, err := decoder.CookieBearer(r, cookieName, identityhttp.HeaderOptional)
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	if !present {
		return in, getFailure{status: http.StatusUnauthorized, code: "transfer_denied"}
	}
	token, err := session.ParseToken(wire.Token())
	credential, ok := cookieCredential(token, err)
	if !ok {
		return in, identityhttp.ErrInvalidInput
	}
	in = transferIngress{facts: facts, key: key, cookie: token, credential: credential}
	var flow string
	if generate {
		body, err := identityhttp.DecodeJSON[struct {
			FlowID string `json:"flowID"`
		}](decoder, r)
		if err != nil || len(r.Trailer) != 0 {
			return transferIngress{}, identityhttp.ErrInvalidInput
		}
		flow = body.FlowID
		in.csrf, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
		if err != nil {
			return transferIngress{}, getFailure{status: http.StatusForbidden, code: "origin_or_csrf_denied"}
		}
	} else {
		for field := range r.Header {
			if strings.EqualFold(field, "X-CSRF-Token") {
				return transferIngress{}, identityhttp.ErrInvalidInput
			}
		}
		body, err := identityhttp.DecodeJSON[struct {
			FlowID string `json:"flowID"`
			Proof  string `json:"proof"`
		}](decoder, r)
		if err != nil || len(r.Trailer) != 0 {
			return transferIngress{}, identityhttp.ErrInvalidInput
		}
		flow = body.FlowID
		in.proof, err = capability.ParseProof(body.Proof, limits)
		if err != nil {
			return transferIngress{}, identityhttp.ErrInvalidInput
		}
	}
	in.flow, err = identity.ParsePreAuthTransactionID(flow)
	if err != nil {
		return transferIngress{}, identityhttp.ErrInvalidInput
	}
	return in, nil
}

func handleTransfer(w http.ResponseWriter, ctx context.Context, in transferIngress, c TransferOperationsConfig, generate bool) {
	var (
		receipt identity.CommandResult
		replay  bool
		err     error
		gen     TransferGeneration
		cons    TransferConsumption
	)
	if generate {
		gen, err = c.Generate(ctx, TransferGenerateInput{Source: session.GetRequest{TenantID: in.facts.TenantID(), Credential: in.credential}, CSRF: in.csrf, FlowID: in.flow, RequestKey: in.key, Origin: in.facts.Origin(), Network: in.facts.ClientIP()})
		receipt, replay = gen.Receipt, gen.Replayed
	} else {
		cons, err = c.Consume(ctx, TransferConsumeInput{TenantID: in.facts.TenantID(), FlowID: in.flow, Cookie: in.cookie, Proof: in.proof, RequestKey: in.key, Origin: in.facts.Origin(), Network: in.facts.ClientIP()})
		receipt, replay = cons.Receipt, cons.Replayed
	}
	operation := transferConsumeOperation
	if generate {
		operation = transferGenerateOperation
	}
	command, _ := identity.ParseCommandID(string(receipt.Binding.CommandID))
	if command == "" || receipt.Binding.TenantID != in.facts.TenantID() || receipt.Binding.OperationID != operation {
		if receipt.Binding.CommandID != "" || receipt.Outcome != identity.CommitOutcomeInvalid {
			// The owner answered with a receipt the transport cannot tie to
			// this request, so it may have committed: the outcome is unknown,
			// and the owner's command is not echoed.
			sendTransfer(w, http.StatusServiceUnavailable, transferResponse{CommitOutcome: logoutOutcome(identity.CommitOutcomeUnknown), Error: "unavailable"})
			return
		}
		sendTransferFailure(w, err)
		return
	}
	out := transferResponse{CommitOutcome: logoutOutcome(receipt.Outcome), CommandID: command}
	if receipt.Outcome == identity.CommitOutcomeInvalid {
		// A receipt bound to this request but without a defined outcome may
		// still describe a commit.
		out.CommitOutcome = logoutOutcome(identity.CommitOutcomeUnknown)
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted || err != nil || ctx.Err() != nil {
		status, code := transferNativeFailure(receipt.Outcome, err)
		out.Error = code
		sendTransfer(w, status, out)
		return
	}
	if replay {
		sendTransfer(w, http.StatusOK, out)
		return
	}
	if generate {
		if now := c.Now(); !now.IsZero() && now.Before(gen.ExpiresAt) {
			err = gen.Proof.Transfer(ctx, func(ctx context.Context, bytes []byte) error {
				if now := c.Now(); ctx.Err() != nil || now.IsZero() || !now.Before(gen.ExpiresAt) {
					return session.ErrUnavailable
				}
				out.Proof = string(bytes)
				return nil
			})
			if err == nil {
				out.ExpiresAt = &gen.ExpiresAt
			}
		}
	} else {
		out.Token, err = cons.Token.Reveal()
	}
	if err != nil || ctx.Err() != nil || out.Proof == "" && out.Token == "" {
		out.Proof, out.Token, out.ExpiresAt = "", "", nil
		out.Error = "unavailable"
		sendTransfer(w, http.StatusServiceUnavailable, out)
		return
	}
	sendTransfer(w, http.StatusOK, out)
}

func transferNativeFailure(outcome identity.CommitOutcome, err error) (int, string) {
	switch outcome {
	case identity.CommitOutcomeInProgress:
		return http.StatusConflict, "in_progress"
	case identity.CommitOutcomeConflict:
		return http.StatusConflict, "conflict"
	case identity.CommitOutcomeUnknown, identity.CommitOutcomeCommitted:
		return http.StatusServiceUnavailable, "unavailable"
	}
	var forbidden identity.ForbiddenError
	var unauthenticated identity.UnauthenticatedError
	if errors.As(err, &forbidden) || errors.As(err, &unauthenticated) || errors.Is(err, session.ErrUnauthenticated) {
		return http.StatusForbidden, "transfer_denied"
	}
	return http.StatusServiceUnavailable, "unavailable"
}

func sendTransferFailure(w http.ResponseWriter, err error) {
	status, code := transferNativeFailure(0, err)
	var rejected getFailure
	if errors.As(err, &rejected) {
		status, code = rejected.status, rejected.code
		if rejected.allow != "" {
			w.Header().Set("Allow", rejected.allow)
		}
		if rejected.retry > 0 {
			refreshRetryAfter(w, rejected.retry)
		}
	} else if errors.Is(err, identityhttp.ErrInvalidInput) {
		status, code = http.StatusBadRequest, "invalid_request"
	}
	sendTransfer(w, status, transferResponse{CommitOutcome: "none", Error: code})
}

func sendTransfer(w http.ResponseWriter, status int, out transferResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
