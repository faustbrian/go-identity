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
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	deletionRequestOperation = identity.DeletionRequestOperation
	deletionRequestPath      = "/v1/deletion/request"
	deletionConfirmOperation = identity.DeletionConfirmOperation
	deletionConfirmPath      = "/v1/deletion/confirm"
	// deletionTokenMaximum bounds the opaque confirmation token on the wire.
	deletionTokenMaximum = 4096
	// deletionProofPurpose is the purpose POST /v1/password/verify binds
	// into the proof this request consumes.
	deletionProofPurpose = "identity.password.verify"
)

// DeletionRequestInput borrows the original browser credentials for one
// self-service deletion request. Proof is the original signed password proof
// POST /v1/password/verify issued for action identity.deletion.request, loaded
// from the native proof source by the caller's proofID; the caller's copy of
// it grants nothing. The owner must still verify it against the session and
// consume it once. Network and tenant come from trusted host resolution. Do
// not retain, log, serialize or persist it.
type DeletionRequestInput struct {
	Source  session.GetRequest
	Cookie  authentication.BearerCredential
	CSRF    session.CSRFToken
	Origin  string
	Network identityhttp.NetworkFacts
	Key     identity.IdempotencyKey
	Proof   auth.ReauthenticationProof
}

// DeletionRequestOutcome is the original request's committed receipt.
// ConfirmationToken is the one-use confirmation bearer, released only by the
// call that committed it; a same-key replay carries none. ExpiresAt is the
// token's exclusive expiry.
type DeletionRequestOutcome struct {
	CommandID         identity.CommandID
	ConfirmationToken string
	ExpiresAt         time.Time
}

// DeletionConfirmInput borrows the original browser credentials and the
// confirmation token for one confirmation attempt.
type DeletionConfirmInput struct {
	Source            session.GetRequest
	Cookie            authentication.BearerCredential
	CSRF              session.CSRFToken
	Origin            string
	Network           identityhttp.NetworkFacts
	ConfirmationToken string
}

// DeletionConfirmOutcome is the committed pending deletion: the identity is
// suspended as deletion-pending with every consumer pending.
type DeletionConfirmOutcome struct {
	CommandID  identity.CommandID
	CascadeID  identity.CascadeID
	Generation uint64
}

// DeletionAdmit charges the request's rate.secret buckets for the
// authenticated subject. The owner must call it exactly once, after
// authenticating the session and before consuming the proof or committing;
// an outcome reported without exactly one call answers 503 unknown.
type DeletionAdmit func(ctx context.Context, tenant identity.TenantID, user identity.UserID) error

// DeletionConfirmAdmit charges the confirmation's rate.secret buckets for
// the authenticated subject and the original request command that issued the
// confirmation, so every attempt at one confirmation shares a budget. The owner
// must call it exactly once, before consuming the confirmation or committing;
// an outcome reported without exactly one call answers 503 unknown.
type DeletionConfirmAdmit func(ctx context.Context, tenant identity.TenantID, user identity.UserID, command identity.CommandID) error

// DeletionConfig selects the fresh ordinary password-browser self-service
// deletion routes. Proofs is the native signed-proof source POST
// /v1/password/verify writes to. Request must authenticate the original
// cookie and stored CSRF, call its admit exactly once before any proof
// consumption or commit, consume the password proof once and issue the
// one-use confirmation through the native deletion owner. Confirm must
// authenticate the same original session and stored CSRF, call its admit
// exactly once before committing, and consume the confirmation through the
// same owner. Dependencies are borrowed, concurrency-safe and bounded.
type DeletionConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	Proofs          auth.ReauthenticationSource
	MaximumDuration time.Duration
	Request         func(context.Context, DeletionRequestInput, DeletionAdmit) (DeletionRequestOutcome, error)
	Confirm         func(context.Context, DeletionConfirmInput, DeletionConfirmAdmit) (DeletionConfirmOutcome, error)
}

// Format redacts every credential-bearing value.
func (DeletionRequestInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.DeletionRequestInput(redacted)")
}

// LogValue returns no credentials, request key or subject metadata.
func (DeletionRequestInput) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.DeletionRequestInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (DeletionRequestInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit credential serialization.
func (DeletionRequestInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// Format redacts the confirmation token.
func (DeletionRequestOutcome) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.DeletionRequestOutcome(redacted)")
}

// MarshalJSON denies implicit bearer serialization.
func (DeletionRequestOutcome) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Format redacts every credential-bearing value.
func (DeletionConfirmInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.DeletionConfirmInput(redacted)")
}

// LogValue returns no credentials.
func (DeletionConfirmInput) LogValue() slog.Value {
	return slog.StringValue("sessionhttp.DeletionConfirmInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (DeletionConfirmInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit credential serialization.
func (DeletionConfirmInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (c DeletionConfig) valid() bool {
	return c.Request != nil && c.Confirm != nil && c.Rate.Configured() && !preAuthNil(c.Proofs) && strings.HasPrefix(string(c.Origin), "https://") &&
		c.MaximumDuration >= time.Millisecond && c.MaximumDuration <= 30*time.Second
}

// NewDeletionOperations constructs POST /v1/deletion/request and
// POST /v1/deletion/confirm. It performs no IO.
func NewDeletionOperations(c DeletionConfig) ([]identityhttp.OperationDescriptor, error) {
	if !c.valid() {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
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
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	request, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[deletionRequestIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (deletionRequestIngress, error) {
			return decodeDeletionRequest(r, c.Origin, cookie.Name, network, decoder, csrf)
		},
		Authenticate: func(_ *http.Request, in deletionRequestIngress) (deletionRequestIngress, error) { return in, nil },
		Admit:        func(*http.Request, deletionRequestIngress) error { return nil },
		Reject:       func(w http.ResponseWriter, _ *http.Request, err error) { writeDeletionFailure(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in deletionRequestIngress) {
			handleDeletionRequest(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return nil, err
	}
	confirm, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[deletionConfirmIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (deletionConfirmIngress, error) {
			return decodeDeletionConfirm(r, c.Origin, cookie.Name, network, decoder, csrf)
		},
		Authenticate: func(_ *http.Request, in deletionConfirmIngress) (deletionConfirmIngress, error) { return in, nil },
		Admit:        func(*http.Request, deletionConfirmIngress) error { return nil },
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			clearDeletionCookieOn401(r.Context(), err)
			writeDeletionFailure(w, err)
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in deletionConfirmIngress) {
			handleDeletionConfirm(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return nil, err
	}
	policy := deletionCSRF
	requestOp, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: deletionRequestOperation, CSRF: policy, MaximumSerializedBytes: 16 << 10,
		Handler: &protectedPipeline{pipeline: request, serve: serveDeletionRequest},
	})
	if err != nil {
		return nil, err
	}
	requestOp.Wire = deletionRequestWire(cookie.Name)
	deletion := cookie.String()
	confirmOp, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: deletionConfirmOperation, CSRF: policy, MaximumSerializedBytes: 16 << 10,
		Handler: &protectedPipeline{pipeline: confirm, serve: func(pipeline http.Handler, w http.ResponseWriter, r *http.Request) {
			serveDeletionConfirm(pipeline, w, r, deletion)
		}},
	})
	if err != nil {
		return nil, err
	}
	confirmOp.Wire = deletionConfirmWire(cookie.Name)
	return []identityhttp.OperationDescriptor{requestOp, confirmOp}, nil
}

// deletionCSRF is both routes' CSRF policy: exact Origin and the original
// stored session synchronizer in X-CSRF-Token, checked again in native Work.
var deletionCSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny} // #nosec G101 -- TokenHeader is the header name, not a credential

type deletionRequestIngress struct {
	facts identityhttp.NetworkFacts
	input DeletionRequestInput
	proof deletionProofProjection
}

// deletionProofProjection is the proof object POST /v1/password/verify
// returned. It only locates the original signed record, which must match it.
type deletionProofProjection struct {
	ProofID   string    `json:"proofID"`
	Purpose   string    `json:"purpose"`
	Action    string    `json:"action"`
	Audience  string    `json:"audience"`
	IssuedAt  time.Time `json:"issuedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type deletionConfirmIngress struct {
	facts identityhttp.NetworkFacts
	input DeletionConfirmInput
}

type deletionAttempt struct {
	// clear sends the session cookie deletion with a committed confirmation
	// or a 401, when the cookie is dead either way.
	clear bool
}

type deletionAttemptKey struct{}

func serveDeletionRequest(pipeline http.Handler, w http.ResponseWriter, r *http.Request) {
	serveSessionCookies(pipeline, w, r, func() []string { return nil })
}

// clearDeletionCookieOn401 marks the confirmation's session cookie for
// deletion when the answer is 401.
func clearDeletionCookieOn401(ctx context.Context, err error) {
	if attempt, ok := ctx.Value(deletionAttemptKey{}).(*deletionAttempt); ok && (errors.Is(err, session.ErrUnauthenticated) || errors.As(err, new(identity.UnauthenticatedError))) {
		attempt.clear = true
	}
}

func serveDeletionConfirm(pipeline http.Handler, w http.ResponseWriter, r *http.Request, deletion string) {
	attempt := &deletionAttempt{}
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), deletionAttemptKey{}, attempt))
	}
	serveSessionCookies(pipeline, w, r, func() []string {
		if attempt.clear {
			return []string{deletion}
		}
		return nil
	})
}

// decodeDeletionCredentials checks the route, method, tenant host, Origin,
// cookie and stored synchronizer shared by both routes.
func decodeDeletionCredentials(r *http.Request, path string, origin identityhttp.Origin, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (identityhttp.NetworkFacts, session.GetRequest, authentication.BearerCredential, session.CSRFToken, error) {
	var facts identityhttp.NetworkFacts
	var source session.GetRequest
	var wire authentication.BearerCredential
	var token session.CSRFToken
	if r == nil || r.URL == nil {
		return facts, source, wire, token, identityhttp.ErrInvalidInput
	}
	if r.URL.Path != path || r.URL.EscapedPath() != path {
		return facts, source, wire, token, getFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return facts, source, wire, token, getFailure{status: 405, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return facts, source, wire, token, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(origin) || facts.Scheme() != "https" {
		return facts, source, wire, token, getFailure{status: 421, code: "misdirected_request"}
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return facts, source, wire, token, identityhttp.ErrInvalidInput
	}
	wire, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return facts, source, wire, token, identityhttp.ErrInvalidInput
	}
	if !present {
		return facts, source, wire, token, session.ErrUnauthenticated
	}
	parsed, err := session.ParseToken(wire.Token())
	if err != nil {
		return facts, source, wire, token, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, parsed)
	if err != nil {
		return facts, source, wire, token, identityhttp.ErrInvalidInput
	}
	token, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return facts, source, wire, token, getFailure{status: 403, code: "origin_or_csrf_denied"}
	}
	return facts, session.GetRequest{TenantID: facts.TenantID(), Credential: credential}, wire, token, nil
}

func decodeDeletionRequest(r *http.Request, origin identityhttp.Origin, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (deletionRequestIngress, error) {
	var zero deletionRequestIngress
	facts, source, wire, synchronizer, err := decodeDeletionCredentials(r, deletionRequestPath, origin, cookie, network, decoder, csrf)
	if err != nil {
		return zero, err
	}
	key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil || !present {
		return zero, identityhttp.ErrInvalidInput
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(r.Trailer) != 0 || len(fields) != 1 {
		return zero, identityhttp.ErrInvalidInput
	}
	var projection map[string]json.RawMessage
	if json.Unmarshal(fields["proof"], &projection) != nil || len(projection) != 6 {
		return zero, identityhttp.ErrInvalidInput
	}
	var proof deletionProofProjection
	if json.Unmarshal(fields["proof"], &proof) != nil || len(proof.ProofID) == 0 || len(proof.ProofID) > 128 || proof.IssuedAt.IsZero() || proof.ExpiresAt.IsZero() {
		return zero, identityhttp.ErrInvalidInput
	}
	for _, name := range []string{"proofID", "purpose", "action", "audience", "issuedAt", "expiresAt"} {
		if _, ok := projection[name]; !ok {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	return deletionRequestIngress{facts: facts, proof: proof, input: DeletionRequestInput{Source: source, Cookie: wire, CSRF: synchronizer, Origin: facts.Origin(), Network: facts, Key: key}}, nil
}

func decodeDeletionConfirm(r *http.Request, origin identityhttp.Origin, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder) (deletionConfirmIngress, error) {
	var zero deletionConfirmIngress
	facts, source, wire, synchronizer, err := decodeDeletionCredentials(r, deletionConfirmPath, origin, cookie, network, decoder, csrf)
	if err != nil {
		return zero, err
	}
	// A confirmation is one original command; no retry key is accepted.
	if _, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil || present {
		return zero, identityhttp.ErrInvalidInput
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	var token string
	if err != nil || len(r.Trailer) != 0 || len(fields) != 1 || json.Unmarshal(fields["confirmationToken"], &token) != nil || len(token) == 0 || len(token) > deletionTokenMaximum {
		return zero, identityhttp.ErrInvalidInput
	}
	return deletionConfirmIngress{facts: facts, input: DeletionConfirmInput{Source: source, Cookie: wire, CSRF: synchronizer, Origin: facts.Origin(), Network: facts, ConfirmationToken: token}}, nil
}

type deletionRequestResponse struct {
	CommandID         identity.CommandID `json:"commandID"`
	CommitOutcome     string             `json:"commitOutcome"`
	ConfirmationToken string             `json:"confirmationToken,omitempty"`
	ExpiresAt         string             `json:"expiresAt"`
}

type deletionConfirmResponse struct {
	CommandID     identity.CommandID `json:"commandID"`
	CommitOutcome string             `json:"commitOutcome"`
	Status        string             `json:"status"`
	CascadeID     identity.CascadeID `json:"cascadeID"`
	Generation    uint64             `json:"generation"`
}

func handleDeletionRequest(w http.ResponseWriter, ctx context.Context, c DeletionConfig, in deletionRequestIngress) {
	record, err := c.Proofs.Reauthentication(ctx, auth.ProofID(in.proof.ProofID))
	if ctx.Err() != nil || err != nil && !errors.Is(err, auth.ErrInvalidProof) {
		writeDeletionFailure(w, identityhttp.ErrUnavailable)
		return
	}
	p := record.Proof
	if err != nil || string(p.Proof.ID) != in.proof.ProofID || p.Proof.Tenant != string(in.facts.TenantID()) || string(p.Proof.Purpose) != deletionProofPurpose || in.proof.Purpose != deletionProofPurpose ||
		p.Action != deletionRequestOperation || in.proof.Action != deletionRequestOperation || p.Proof.Audience != in.proof.Audience || !p.Proof.IssuedAt.Equal(in.proof.IssuedAt) || !p.Proof.ExpiresAt.Equal(in.proof.ExpiresAt) {
		// The owner's refusal code, so the answer does not say which layer
		// refused.
		writeDeletionFailure(w, identity.ForbiddenError{})
		return
	}
	in.input.Proof = p
	calls := 0
	var admissionErr error
	out, err := c.Request(ctx, in.input, func(ctx context.Context, tenant identity.TenantID, user identity.UserID) error {
		calls++
		if calls != 1 || tenant != in.facts.TenantID() {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		decision, err := c.Rate.Admit(ctx, in.facts, identityhttp.KeyedSecretRateRequest{OperationID: deletionRequestOperation, UserID: user, IdempotencyKey: in.input.Key})
		admissionErr = privacyDownloadRateResult(decision, err)
		return admissionErr
	})
	if admissionErr != nil {
		writeDeletionFailure(w, admissionErr)
		return
	}
	if err != nil {
		// No command is bound to a request before it commits, so an unknown
		// outcome names none.
		writeDeletionOwnerFailure(w, err, "")
		return
	}
	if _, idErr := identity.ParseCommandID(string(out.CommandID)); idErr != nil || calls != 1 || out.ExpiresAt.IsZero() || len(out.ConfirmationToken) > deletionTokenMaximum {
		// The owner answered after its command may have run.
		writeDeletionUnknown(w, "")
		return
	}
	writeDeletionJSON(w, http.StatusOK, deletionRequestResponse{CommandID: out.CommandID, CommitOutcome: "committed", ConfirmationToken: out.ConfirmationToken, ExpiresAt: out.ExpiresAt.UTC().Format(time.RFC3339)})
}

func handleDeletionConfirm(w http.ResponseWriter, ctx context.Context, c DeletionConfig, in deletionConfirmIngress) {
	attempt, ok := ctx.Value(deletionAttemptKey{}).(*deletionAttempt)
	if !ok {
		writeDeletionFailure(w, identityhttp.ErrUnavailable)
		return
	}
	calls := 0
	var admissionErr error
	var admitted identity.CommandID
	out, err := c.Confirm(ctx, in.input, func(ctx context.Context, tenant identity.TenantID, user identity.UserID, command identity.CommandID) error {
		calls++
		if calls == 1 {
			admitted = command
		}
		if calls != 1 || tenant != in.facts.TenantID() {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		decision, err := c.Rate.AdmitOriginalCommand(ctx, in.facts, identityhttp.OriginalCommandSecretRateRequest{OperationID: deletionConfirmOperation, UserID: user, CommandID: command})
		admissionErr = privacyDownloadRateResult(decision, err)
		return admissionErr
	})
	if admissionErr != nil {
		writeDeletionFailure(w, admissionErr)
		return
	}
	// Only the command the owner admitted is bound to this confirmation; an
	// unknown outcome names it only when the owner's answer names the same.
	if err != nil {
		clearDeletionCookieOn401(ctx, err)
		writeDeletionOwnerFailure(w, err, admitted)
		return
	}
	_, idErr := identity.ParseCommandID(string(out.CommandID))
	_, cascadeErr := identity.ParseCascadeID(string(out.CascadeID))
	if idErr != nil || cascadeErr != nil || out.Generation != 1 || calls != 1 {
		writeDeletionUnknown(w, boundDeletionCommand(out.CommandID, admitted))
		return
	}
	// The identity is deletion-pending and its session refused: clear the
	// cookie.
	attempt.clear = true
	writeDeletionJSON(w, http.StatusOK, deletionConfirmResponse{CommandID: out.CommandID, CommitOutcome: "committed", Status: "deletion-pending", CascadeID: out.CascadeID, Generation: out.Generation})
}

func writeDeletionJSON(w http.ResponseWriter, status int, body any) {
	wire, err := json.Marshal(body)
	if err != nil {
		writeDeletionFailure(w, identityhttp.ErrUnavailable)
		return
	}
	privacyDownloadHeaders(w)
	response(w, status, string(wire))
}

// writeDeletionUnknown answers an outcome that may have committed: 503 with
// commitOutcome unknown, naming command only when it is bound to the request.
// A 503 without commitOutcome means nothing was committed.
func writeDeletionUnknown(w http.ResponseWriter, command identity.CommandID) {
	body := map[string]string{"commitOutcome": "unknown", "error": "unavailable"}
	if _, err := identity.ParseCommandID(string(command)); err == nil {
		body["commandID"] = string(command)
	}
	writeDeletionJSON(w, http.StatusServiceUnavailable, body)
}

// boundDeletionCommand returns named when it is the bound command, otherwise
// nothing: an owner's answer alone never supplies a command to disclose.
func boundDeletionCommand(named, bound identity.CommandID) identity.CommandID {
	if bound == "" || named != bound {
		return ""
	}
	return bound
}

// writeDeletionOwnerFailure maps an owner's answer. Its closed refusals and
// definite not-committed outcomes keep their status; anything else came after
// the owner may have committed and answers 503 unknown, naming bound only
// when the owner's unknown outcome names the same command.
func writeDeletionOwnerFailure(w http.ResponseWriter, err error, bound identity.CommandID) {
	if unknown, ok := errors.AsType[identity.UnknownCommitError](err); ok {
		writeDeletionUnknown(w, boundDeletionCommand(unknown.CommandID, bound))
		return
	}
	known := errors.As(err, new(identity.UnknownCommitError)) || errors.As(err, new(identity.SoleOrganizationOwnerError)) || errors.As(err, new(identity.OrganizationOwnershipUnboundedError)) || errors.As(err, new(identity.ConflictError)) || errors.As(err, new(identity.ForbiddenError)) ||
		errors.Is(err, session.ErrUnauthenticated) || errors.As(err, new(identity.UnauthenticatedError)) || errors.As(err, new(identity.InvalidInputError)) ||
		errors.As(err, new(identity.UnavailableError)) || errors.As(err, new(identity.CancelledError)) || errors.As(err, new(identity.DeadlineExceededError)) || errors.Is(err, identityhttp.ErrUnavailable)
	if !known {
		writeDeletionUnknown(w, "")
		return
	}
	writeDeletionFailure(w, err)
}

func writeDeletionFailure(w http.ResponseWriter, err error) {
	var failure getFailure
	var unknown identity.UnknownCommitError
	switch {
	case errors.As(err, &failure):
	case errors.As(err, &unknown):
		writeDeletionUnknown(w, "")
		return
	case errors.As(err, new(identity.SoleOrganizationOwnerError)):
		failure = getFailure{status: http.StatusConflict, code: "sole_owner"}
	case errors.As(err, new(identity.OrganizationOwnershipUnboundedError)):
		failure = getFailure{status: http.StatusConflict, code: "ownership_unbounded"}
	case errors.As(err, new(identity.ConflictError)):
		failure = getFailure{status: http.StatusConflict, code: "conflict"}
	case errors.As(err, new(identity.ForbiddenError)):
		failure = getFailure{status: http.StatusForbidden, code: "forbidden"}
	case errors.Is(err, session.ErrUnauthenticated), errors.As(err, new(identity.UnauthenticatedError)):
		failure = getFailure{status: http.StatusUnauthorized, code: "unauthenticated"}
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.As(err, new(identity.InvalidInputError)):
		failure = getFailure{status: http.StatusBadRequest, code: "invalid_request"}
	default:
		failure = getFailure{status: http.StatusServiceUnavailable, code: "unavailable"}
	}
	if failure.allow != "" {
		w.Header().Set("Allow", failure.allow)
	}
	if failure.retry > 0 {
		refreshRetryAfter(w, failure.retry)
	}
	writeDeletionJSON(w, failure.status, map[string]string{"error": failure.code})
}
