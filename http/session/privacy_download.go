package sessionhttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	privacyIssueOperation    = "identity.privacy-export.download-capability-issue"
	privacyDownloadOperation = "identity.privacy-export.download"
	privacyIssuePath         = "/v1/privacy-export/download-capability-issue"
	privacyDownloadPath      = "/v1/privacy-export/download"
)

// PrivacyDownloadAdmit receives trusted subject and optional original grant
// metadata from the native owner, never from unverified transport input. The
// native owner calls it once synchronously, before archive I/O or protected work.
type PrivacyDownloadAdmit func(context.Context, identity.TenantID, identity.UserID, string, time.Duration) error

// PrivacyDownloadConfig selects one fixed browser origin, audience and ordinary
// session cookie. Borrow the native owners and shared limiter for the lifetime
// of the returned operations. Only a newly acknowledged issuance or download
// may return a result; request retries never receive previous secret output.
type PrivacyDownloadConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Audience        string
	Cookie          session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	Issue           func(context.Context, PrivacyDownloadIssueInput, PrivacyDownloadAdmit) (PrivacyDownloadIssueResult, error)
	Download        func(context.Context, PrivacyDownloadInput, PrivacyDownloadAdmit) (PrivacyDownloadResult, error)
}

// PrivacyDownloadIssueInput borrows the original cookie and stored CSRF token.
type PrivacyDownloadIssueInput struct {
	Source          session.GetRequest
	CSRF            session.CSRFToken
	Origin          string
	JobID           identity.PrivacyExportJobID
	ExpectedVersion uint64
}

func (PrivacyDownloadIssueInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloadInput borrows the cookie and capability, but contains no
// caller-selected publication version or retry key.
type PrivacyDownloadInput struct {
	Source session.GetRequest
	Origin string
	JobID  identity.PrivacyExportJobID
	Proof  capability.Proof
}

func (PrivacyDownloadInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// PrivacyDownloadIssueResult contains the one newly acknowledged short-lived
// capability and the original publication version, not a recovery receipt.
type PrivacyDownloadIssueResult struct {
	Capability capability.Proof
	ExpiresAt  time.Time
	Version    uint64
}

func (PrivacyDownloadIssueResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloadResult transfers the ownership of a verified plaintext body
// to the handler, even on failure. ByteLength and SHA256 describe that body.
type PrivacyDownloadResult struct {
	Body       io.ReadCloser
	ByteLength uint64
	SHA256     [32]byte
}

func (PrivacyDownloadResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type privacyDownloadIngress struct {
	facts    identityhttp.NetworkFacts
	issue    PrivacyDownloadIssueInput
	download PrivacyDownloadInput
}

// NewPrivacyDownloadOperations builds the two opt-in canonical descriptors
// owned by identity. No route, cookie or metadata is installed by construction.
func NewPrivacyDownloadOperations(c PrivacyDownloadConfig) ([]identityhttp.OperationDescriptor, error) {
	if c.Issue == nil || c.Download == nil || c.Now == nil || !c.Rate.Configured() {
		return nil, identityhttp.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(string(c.Origin), c.Audience, session.TransferResponseOnly); err != nil {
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
	operations := make([]identityhttp.OperationDescriptor, 0, 2)
	for _, issue := range []bool{true, false} {
		operation, path := privacyDownloadOperation, privacyDownloadPath
		policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		if issue {
			operation, path = privacyIssueOperation, privacyIssuePath
			policy.Mode, policy.TokenHeader = identityhttp.CSRFSessionState, "X-CSRF-Token"
		}
		pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[privacyDownloadIngress]{
			MaximumDuration: c.MaximumDuration,
			Decode: func(r *http.Request) (privacyDownloadIngress, error) {
				return decodePrivacyDownload(r, c, network, decoder, guard, csrf, cookie.Name, path, issue)
			},
			Authenticate: func(_ *http.Request, in privacyDownloadIngress) (privacyDownloadIngress, error) { return in, nil },
			Admit: func(r *http.Request, in privacyDownloadIngress) error {
				decision, err := c.Rate.AdmitPrivacyExportIP(r.Context(), in.facts, operation)
				return privacyDownloadRateResult(decision, err)
			},
			Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectPrivacyDownload(w, err) },
			Handle: func(w http.ResponseWriter, r *http.Request, in privacyDownloadIngress) {
				handlePrivacyDownload(w, r.Context(), c, in, operation, issue)
			},
		})
		if err != nil {
			return nil, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "identity", OperationID: operation, Handler: pipeline, CSRF: policy, MaximumSerializedBytes: 16 << 10,
		})
		if err != nil {
			return nil, err
		}
		op.Wire = privacyDownloadWire(operation, cookie.Name, issue)
		operations = append(operations, op)
	}
	return operations, nil
}

func decodePrivacyDownload(r *http.Request, c PrivacyDownloadConfig, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, guard *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder, cookie, path string, issue bool) (privacyDownloadIngress, error) {
	var in privacyDownloadIngress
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
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(c.Origin) {
		return in, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
	}
	if _, err := guard.CheckBound(r, c.Origin); err != nil {
		return in, getFailure{status: http.StatusForbidden, code: "origin_denied"}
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
	source := session.GetRequest{TenantID: facts.TenantID(), Credential: credential}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(r.Trailer) != 0 {
		return in, identityhttp.ErrInvalidInput
	}
	// The bounded decoder rejects duplicates. Use exact field lookup here
	// because encoding/json's struct binder also accepts case-insensitive keys.
	var jobWire string
	if err := json.Unmarshal(fields["jobID"], &jobWire); err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	job, err := identity.ParsePrivacyExportJobID(jobWire)
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	if issue {
		var version uint64
		var audience string
		if len(fields) != 3 || json.Unmarshal(fields["expectedVersion"], &version) != nil || version == 0 ||
			json.Unmarshal(fields["audience"], &audience) != nil || audience != c.Audience {
			return in, identityhttp.ErrInvalidInput
		}
		proof, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
		if err != nil {
			return in, getFailure{status: http.StatusForbidden, code: "origin_or_csrf_denied"}
		}
		in.issue = PrivacyDownloadIssueInput{Source: source, CSRF: proof, Origin: facts.Origin(), JobID: job, ExpectedVersion: version}
	} else {
		var raw string
		if len(fields) != 2 || json.Unmarshal(fields["capability"], &raw) != nil || len(raw) > 8192 {
			return in, identityhttp.ErrInvalidInput
		}
		proof, err := capability.ParseProof(raw, capability.DefaultLimits())
		if err != nil {
			return in, identityhttp.ErrInvalidInput
		}
		in.download = PrivacyDownloadInput{Source: source, Origin: facts.Origin(), JobID: job, Proof: proof}
	}
	in.facts = facts
	return in, nil
}

func privacyDownloadRateResult(out identityhttp.AuthRateResult, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: out.RetryAfter}
	}
	if err != nil || !out.Allowed {
		return identityhttp.ErrUnavailable
	}
	return nil
}

func handlePrivacyDownload(w http.ResponseWriter, ctx context.Context, c PrivacyDownloadConfig, in privacyDownloadIngress, operation string, issue bool) {
	calls := 0
	var admissionErr error
	admit := func(ctx context.Context, tenant identity.TenantID, user identity.UserID, grant string, duration time.Duration) error {
		calls++
		if calls != 1 || tenant != in.facts.TenantID() {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		decision, err := c.Rate.AdmitPrivacyExportSubject(ctx, in.facts, identityhttp.PrivacyExportSecretRateRequest{
			OperationID: operation, UserID: user, GrantID: grant, GrantLifetime: duration,
		})
		admissionErr = privacyDownloadRateResult(decision, err)
		return admissionErr
	}
	if issue {
		out, err := c.Issue(ctx, in.issue, admit)
		if err = privacyDownloadResponseError(ctx, err, admissionErr, calls); err != nil {
			rejectPrivacyDownload(w, err)
			return
		}
		if out.Version != in.issue.ExpectedVersion || out.ExpiresAt.IsZero() {
			rejectPrivacyDownload(w, identityhttp.ErrUnavailable)
			return
		}
		var wire []byte
		err = out.Capability.Transfer(ctx, func(ctx context.Context, proof []byte) error {
			now := c.Now()
			if ctx.Err() != nil || now.IsZero() || !now.Before(out.ExpiresAt) || len(proof) == 0 || len(proof) > 8192 {
				return identityhttp.ErrUnavailable
			}
			var err error
			wire, err = json.Marshal(struct {
				Capability string    `json:"capability"`
				ExpiresAt  time.Time `json:"expiresAt"`
				Version    uint64    `json:"version"`
			}{string(proof), out.ExpiresAt.UTC(), out.Version})
			return err
		})
		defer clear(wire)
		now := c.Now()
		if err != nil || ctx.Err() != nil || now.IsZero() || !now.Before(out.ExpiresAt) {
			rejectPrivacyDownload(w, identityhttp.ErrUnavailable)
			return
		}
		privacyDownloadHeaders(w)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(wire)
		return
	}
	out, err := c.Download(ctx, in.download, admit)
	if out.Body != nil {
		defer out.Body.Close()
	}
	if err = privacyDownloadResponseError(ctx, err, admissionErr, calls); err != nil {
		rejectPrivacyDownload(w, err)
		return
	}
	if out.Body == nil || out.ByteLength == 0 || out.ByteLength > 1<<30 || out.SHA256 == ([32]byte{}) {
		rejectPrivacyDownload(w, identityhttp.ErrUnavailable)
		return
	}
	privacyDownloadHeaders(w)
	w.Header().Set("Content-Length", strconv.FormatUint(out.ByteLength, 10))
	w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(out.SHA256[:])+":")
	w.WriteHeader(http.StatusOK)
	// Content-Length makes a short or failed transfer observable without ever
	// appending an error document to an already committed archive response.
	_, _ = io.CopyN(w, out.Body, int64(out.ByteLength))
}

func privacyDownloadResponseError(ctx context.Context, owner, admission error, calls int) error {
	if admission != nil {
		return admission
	}
	if owner != nil {
		return owner
	}
	if calls != 1 || ctx.Err() != nil {
		return identityhttp.ErrUnavailable
	}
	return nil
}

func rejectPrivacyDownload(w http.ResponseWriter, err error) {
	var failure getFailure
	var unauthorized identity.UnauthenticatedError
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	var unknown identity.UnknownCommitError
	switch {
	case errors.As(err, &failure):
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput):
		failure = getFailure{status: http.StatusBadRequest, code: "invalid_request"}
	case errors.Is(err, session.ErrUnauthenticated), errors.As(err, &unauthorized):
		failure = getFailure{status: http.StatusUnauthorized, code: "download_denied"}
	case errors.As(err, &forbidden):
		failure = getFailure{status: http.StatusForbidden, code: "download_denied"}
	case errors.As(err, &conflict):
		failure = getFailure{status: http.StatusConflict, code: "download_denied"}
	case errors.As(err, &unknown):
		failure = getFailure{status: http.StatusServiceUnavailable, code: "unknown_commit"}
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

func privacyDownloadHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
