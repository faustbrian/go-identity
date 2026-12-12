package mfahttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// TrustedDeviceRevokeConfig explicitly selects cookie-only native self
// revocation without registering a route. Borrowed owners must share native
// authority, honor bounded contexts and support concurrent calls. Proofs must
// return immutable original signed evidence, including consumed history; only
// Service authenticates signatures and atomically consumes proof with device
// invalidation. MaximumAge is positive and at most five minutes and must match
// native freshness policy. MaximumDuration is 1ms..30s. Policy, exact HTTPS
// origins, cookie and prompt concurrency-safe Now are immutable startup inputs.
type TrustedDeviceRevokeConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Proofs          auth.ReauthenticationSource
	Service         mfa.TrustedDeviceRevocationService
	Rate            *identityhttp.KeyedSecretRateLimiter
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
	MaximumAge      time.Duration
}

// Format redacts borrowed authority and policy.
func (TrustedDeviceRevokeConfig) Format(s fmt.State, _ rune) {
	io.WriteString(s, "mfahttp.TrustedDeviceRevokeConfig(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (TrustedDeviceRevokeConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text export.
func (TrustedDeviceRevokeConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue exposes only a fixed marker.
func (TrustedDeviceRevokeConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.TrustedDeviceRevokeConfig(redacted)")
}

type trustedDeviceRevokeState struct {
	enableState
	command  identity.CommandID
	device   mfa.TrustedDeviceID
	origin   identityhttp.Origin
	request  mfa.TrustedDeviceRevokeRequest
	lifetime time.Duration
	until    time.Time
}

func (trustedDeviceRevokeState) Format(s fmt.State, _ rune) {
	io.WriteString(s, "mfahttp.trustedDeviceRevokeState(redacted)")
}
func (trustedDeviceRevokeState) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceRevokeState) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (trustedDeviceRevokeState) LogValue() slog.Value {
	return slog.StringValue("mfahttp.trustedDeviceRevokeState(redacted)")
}

// NewTrustedDeviceRevokeHandler owns POST /v1/mfa/trusted-device-revoke without
// registration. Closed JSON accepts commandID, proofID and optional deviceID;
// only omission selects all owned devices. It requires the actual cookie,
// exact HTTPS Origin and native synchronizer. No subject, freshness or purpose
// override, Authorization, Idempotency-Key, query or trailers are accepted.
// Responses contain no credential and disclose count/propagation only after a
// validated known commit. A no-op is known noncommit, not an ambiguous zero.
func NewTrustedDeviceRevokeHandler(c TrustedDeviceRevokeConfig) (http.Handler, error) {
	return NewTrustedDeviceRevokeHandlerWithMiddleware(c, nil)
}

// NewTrustedDeviceRevokeHandlerWithMiddleware binds hooks to real session and
// original-proof reads, stable original-command quotas and native revocation.
// Exact retries require a current live session and an unchanged signed proof
// still within its original freshness window. They can disclose
// historical commitment; consumed proof history is not fresh proof authority.
// Expired evidence requires the native explicit recovery port, not renewal or
// an automatic second operation. Device revocation does not revoke sessions.
func NewTrustedDeviceRevokeHandlerWithMiddleware(c TrustedDeviceRevokeConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || enableNil(c.Proofs) || enableNil(c.Service) || !c.Rate.Configured() || c.Now == nil || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.MaximumAge <= 0 || c.MaximumAge > 5*time.Minute {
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
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	classify := func(err error) enableFailure {
		var specific enableFailure
		var denied identity.ForbiddenError
		var invalid identity.InvalidInputError
		var conflict identity.ConflictError
		var busy identity.InProgressError
		switch {
		case errors.As(err, &specific):
			return specific
		case errors.Is(err, identityhttp.ErrInvalidInput), errors.As(err, &invalid):
			return enableFailure{status: 400, code: "invalid_request"}
		case errors.As(err, &denied), errors.Is(err, auth.ErrInvalidProof):
			return enableFailure{status: 403, code: "denied"}
		case errors.As(err, &conflict):
			return enableFailure{status: 409, code: "conflict"}
		case errors.As(err, &busy):
			return enableFailure{status: 409, code: "in_progress", retry: busy.RetryAfter}
		default:
			return enableFailure{status: 503, code: "unavailable"}
		}
	}
	writeFailure := func(w http.ResponseWriter, failure enableFailure, observation map[string]any) {
		if observation == nil {
			observation = map[string]any{"commitOutcome": "none"}
		}
		observation["revoked"], observation["error"] = false, failure.code
		if failure.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if failure.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(failure.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		w.WriteHeader(failure.status)
		_ = json.NewEncoder(w).Encode(observation)
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) { writeFailure(w, classify(err), nil) }
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[trustedDeviceRevokeState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (trustedDeviceRevokeState, error) {
			s := trustedDeviceRevokeState{}
			if r.URL.Path != "/v1/mfa/trusted-device-revoke" || r.URL.EscapedPath() != r.URL.Path {
				return s, enableFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, enableFailure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, enableFailure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts = facts
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			var present bool
			s.bearer, present, err = decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			s.csrf, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, enableFailure{status: 403, code: "origin_or_csrf_denied"}
			}
			s.origin, err = origins.Check(r)
			if err != nil {
				return s, enableFailure{status: 403, code: "origin_or_csrf_denied"}
			}
			token, err := session.ParseToken(s.bearer.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.credential, err = session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil || len(body) < 2 || len(body) > 3 {
				return s, identityhttp.ErrInvalidInput
			}
			var command, proof string
			for name, raw := range body {
				switch name {
				case "commandID":
					err = json.Unmarshal(raw, &command)
				case "proofID":
					err = json.Unmarshal(raw, &proof)
				case "deviceID":
					var device string
					if json.Unmarshal(raw, &device) != nil {
						return s, identityhttp.ErrInvalidInput
					}
					id, parseErr := identity.ParseCommandID(device)
					if parseErr != nil {
						return s, identityhttp.ErrInvalidInput
					}
					s.device = mfa.TrustedDeviceID(id)
				default:
					return s, identityhttp.ErrInvalidInput
				}
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			s.command, err = identity.ParseCommandID(command)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			id, err := identity.ParseCommandID(proof)
			if err != nil || id == s.command {
				return s, identityhttp.ErrInvalidInput
			}
			s.proofID = auth.ProofID(id)
			return s, nil
		},
		Authenticate: func(r *http.Request, s trustedDeviceRevokeState) (trustedDeviceRevokeState, error) {
			read, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !read.Authenticated {
				return s, enableFailure{status: 401, code: "denied"}
			}
			b, err := read.Session.Bindings()
			if err != nil || b.TenantID != s.facts.TenantID() || read.ValidateAt(c.Now()) != nil {
				return s, identityhttp.ErrUnavailable
			}
			s.read, s.user = read, b.UserID
			record, err := c.Proofs.Reauthentication(r.Context(), s.proofID)
			if err != nil {
				return s, err
			}
			p, now := record.Proof, c.Now()
			use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(b.TenantID), Subject: string(b.UserID), Purpose: "identity.mfa.trusted-device-revoke", Audience: p.Proof.Audience, Now: now}, SessionID: b.SessionID, SessionVersion: b.Version, Action: "identity.mfa.trusted-device-revoke", MaximumAge: c.MaximumAge}
			if p.Proof.ID != s.proofID || p.Validate(use) != nil || read.ValidateAt(now) != nil {
				return s, identity.ForbiddenError{}
			}
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)}, Action: "identity.mfa.trusted-device-revoke", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
			s.request = mfa.TrustedDeviceRevokeRequest{TenantID: b.TenantID, CommandID: s.command, DeviceID: s.device, FactorProof: p.Proof, Session: s.bearer, CSRFToken: s.csrf, Caller: caller, Origin: string(s.origin), Network: s.facts.ClientIP().String()}
			if s.request.Validate() != nil {
				return s, identity.ForbiddenError{}
			}
			s.lifetime, s.until = p.Proof.ExpiresAt.Sub(p.Proof.IssuedAt), p.Proof.ExpiresAt
			if until := p.Proof.IssuedAt.Add(c.MaximumAge); until.Before(s.until) {
				s.until = until
			}
			if read.ValidUntil().Before(s.until) {
				s.until = read.ValidUntil()
			}
			if s.lifetime <= 0 || !now.Before(s.until) {
				return s, identity.ForbiddenError{}
			}
			return s, nil
		},
		Admit: func(r *http.Request, s trustedDeviceRevokeState) error {
			out, err := c.Rate.AdmitOriginalCommand(r.Context(), s.facts, identityhttp.OriginalCommandSecretRateRequest{OperationID: "identity.mfa.trusted-device-revoke", UserID: s.user, CommandID: s.command, ChallengeID: string(s.proofID), ChallengeLifetime: s.lifetime})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return enableFailure{status: 429, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || s.read.ValidateAt(c.Now()) != nil || !c.Now().Before(s.until) {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s trustedDeviceRevokeState) {
			if s.read.ValidateAt(c.Now()) != nil || !c.Now().Before(s.until) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			result, err := c.Service.TrustedDeviceRevoke(r.Context(), s.request)
			observation := trustedDeviceRevokeObservation(s.command, result, err)
			if err != nil || r.Context().Err() != nil {
				writeFailure(w, classify(err), observation)
				return
			}
			if result.CommandID != s.command || result.Validate() != nil || s.read.ValidateAt(c.Now()) != nil || !c.Now().Before(s.until) {
				writeFailure(w, enableFailure{status: 503, code: "unavailable"}, observation)
				return
			}
			switch result.Outcome {
			case identity.CommitOutcomeCommitted:
				propagation, _ := result.Revocation.Propagation.Bindings()
				status := "pending"
				if propagation.Status == identity.RevocationCompleted {
					status = "completed"
				}
				observation["revoked"] = true
				observation["revocation"] = map[string]any{"revokedCount": result.Revocation.RevokedCount, "propagation": map[string]any{"status": status, "authorityVersion": propagation.AuthorityVersion}}
			case identity.CommitOutcomeNotCommitted:
				observation["revoked"] = false
			case identity.CommitOutcomeConflict:
				writeFailure(w, enableFailure{status: 409, code: "conflict"}, observation)
				return
			case identity.CommitOutcomeInProgress:
				writeFailure(w, enableFailure{status: 409, code: "in_progress"}, observation)
				return
			default:
				writeFailure(w, enableFailure{status: 503, code: "unavailable"}, observation)
				return
			}
			_ = json.NewEncoder(w).Encode(observation)
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

func trustedDeviceRevokeObservation(command identity.CommandID, result mfa.TrustedDeviceRevokeResult, err error) map[string]any {
	if result.CommandID == command && result.Validate() == nil {
		return enableObservation(mfa.EnableResult{CommandID: command, Outcome: result.Outcome})
	}
	// An owner may return only a typed outcome when receipt projection fails.
	// Its exact command binding is still required; arbitrary errors, invalid
	// DTOs and foreign command identities cannot manufacture an observation.
	var unknown identity.UnknownCommitError
	var conflict identity.ConflictError
	var busy identity.InProgressError
	var aborted identity.NotCommittedError
	outcome := identity.CommitOutcomeInvalid
	switch {
	case errors.As(err, &unknown) && unknown.CommandID == command:
		outcome = identity.CommitOutcomeUnknown
	case errors.As(err, &conflict) && conflict.CommandID == command:
		outcome = identity.CommitOutcomeConflict
	case errors.As(err, &busy) && busy.CommandID == command:
		outcome = identity.CommitOutcomeInProgress
	case errors.As(err, &aborted) && aborted.CommandID == command:
		outcome = identity.CommitOutcomeNotCommitted
	}
	return enableObservation(mfa.EnableResult{CommandID: command, Outcome: outcome})
}
