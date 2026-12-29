package mfahttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// OTPActiveStepUpService is the native active email-OTP step-up: a keyed send
// of a purpose-bound challenge, its verification into a one-use action proof,
// and a code-free read of the verification's quota policy and original
// deadline. The read must not compare codes or debit attempts.
type OTPActiveStepUpService interface {
	OtpSend(context.Context, mfa.OtpSendRequest) (mfa.OtpSendResult, error)
	OtpVerify(context.Context, mfa.OtpVerifyRequest) (mfa.OtpVerifyResult, error)
	OTPStepUpRateSource(context.Context, mfa.OtpVerifyRequest) (time.Duration, time.Time, error)
}

// OTPActiveStepUpConfig selects authenticated OTP proof issuance for the
// explicitly permitted actions. Borrowed session, service and rate owners
// must be bounded and safe for concurrent use. Cookie, exact origins,
// revision and Now are trusted startup policy. MaximumDuration is 1ms..30s.
type OTPActiveStepUpConfig struct {
	// Purposes selects exact native targets: factor update, disable,
	// recovery regeneration and the organization archive, restore, delete
	// and owner transfer. A body purpose outside it is refused, never
	// defaulted.
	Purposes        []auth.Purpose
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Service         OTPActiveStepUpService
	SendRate        *identityhttp.AuthRateLimiter
	VerifyRate      *identityhttp.ChallengeVerificationRateLimiter
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format redacts borrowed runtime custody and deployment policy.
func (OTPActiveStepUpConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.OTPActiveStepUpConfig(redacted)")
}

// MarshalJSON rejects implicit configuration export.
func (OTPActiveStepUpConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit configuration export.
func (OTPActiveStepUpConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue returns only a fixed redacted marker.
func (OTPActiveStepUpConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.OTPActiveStepUpConfig(redacted)")
}

// NewOTPActiveStepUpSendHandler owns the singleton X-MFA-Variant: step-up arm
// of POST /v1/mfa/otp-send without registering it. Closed JSON accepts
// factorID, channel "email" and a selected purpose; the Idempotency-Key header
// is required. The original cookie, Origin and CSRF are required. A same-key
// replay answers the original commandID and challengeID and sends nothing.
func NewOTPActiveStepUpSendHandler(c OTPActiveStepUpConfig) (http.Handler, error) {
	return newOTPActiveStepUpHandler(c, false, nil)
}

// NewOTPActiveStepUpSendHandlerWithMiddleware binds hooks to the send arm's
// actual phases.
func NewOTPActiveStepUpSendHandlerWithMiddleware(c OTPActiveStepUpConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newOTPActiveStepUpHandler(c, false, m)
}

// NewOTPActiveStepUpVerifyHandler owns the singleton X-MFA-Variant: step-up
// arm of POST /v1/mfa/otp-verify without registering it. Closed JSON accepts
// commandID, factorID, sendCommandID, code and a selected purpose. Only a
// fresh known commit returns the proofID; a replay never does.
func NewOTPActiveStepUpVerifyHandler(c OTPActiveStepUpConfig) (http.Handler, error) {
	return newOTPActiveStepUpHandler(c, true, nil)
}

// NewOTPActiveStepUpVerifyHandlerWithMiddleware binds hooks to the verify
// arm's actual phases.
func NewOTPActiveStepUpVerifyHandlerWithMiddleware(c OTPActiveStepUpConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newOTPActiveStepUpHandler(c, true, m)
}

// otpStepUpPurpose is the closed set of purposes an OTP step-up may prove.
func otpStepUpPurpose(p auth.Purpose) bool {
	switch p {
	case "identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.recovery-regenerate",
		"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer":
		return true
	default:
		return false
	}
}

type otpStepUpState struct {
	facts      identityhttp.NetworkFacts
	bearer     bearerauth.BearerCredential
	credential session.Credential
	csrf       session.CSRFToken
	origin     identityhttp.Origin
	key        identity.IdempotencyKey
	command    identity.CommandID
	send       identity.CommandID
	factor     mfa.FactorID
	purpose    auth.Purpose
	code       auth.OneTimeCode
	read       session.GetResult
	user       identity.UserID
	sendReq    mfa.OtpSendRequest
	verifyReq  mfa.OtpVerifyRequest
	lifetime   time.Duration
	until      time.Time
}

func newOTPActiveStepUpHandler(c OTPActiveStepUpConfig, verify bool, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || enableNil(c.Service) || c.Now == nil || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		!verify && !c.SendRate.Configured() || verify && !c.VerifyRate.Configured() || len(c.Purposes) == 0 || len(c.Purposes) > 6 {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Purposes = slices.Clone(c.Purposes)
	for i, purpose := range c.Purposes {
		if !otpStepUpPurpose(purpose) || slices.Contains(c.Purposes[:i], purpose) {
			return nil, identityhttp.ErrInvalidInput
		}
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
	path, operation, flag := "/v1/mfa/otp-send", "identity.mfa.otp-send", "accepted"
	if verify {
		path, operation, flag = "/v1/mfa/otp-verify", "identity.mfa.otp-verify", "verified"
	}
	writeFailure := func(w http.ResponseWriter, f enableFailure, observation map[string]any) {
		if observation == nil {
			observation = map[string]any{"commitOutcome": "none"}
		}
		observation[flag] = false
		observation["error"] = f.code
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(observation)
	}
	classify := func(err error) enableFailure {
		var specific enableFailure
		var rejected rejection
		switch {
		case errors.As(err, &specific):
			return specific
		case errors.As(err, &rejected):
			return enableFailure{status: rejected.status, code: rejected.code, retry: rejected.retry}
		case errors.Is(err, identityhttp.ErrInvalidInput) || errors.As(err, new(identity.InvalidInputError)):
			return enableFailure{status: 400, code: "invalid_request"}
		case errors.As(err, new(identity.ProofDeniedError)), errors.As(err, new(identity.ForbiddenError)):
			return enableFailure{status: 403, code: "denied"}
		case errors.As(err, new(identity.ConflictError)):
			return enableFailure{status: 409, code: "conflict"}
		}
		if limited, ok := errors.AsType[otp.SendLimitedError](err); ok && limited.RetryAfter >= time.Second && limited.RetryAfter <= time.Hour {
			return enableFailure{status: 429, code: "send_limited", retry: limited.RetryAfter}
		}
		return enableFailure{status: 503, code: "unavailable"}
	}
	// pending answers an unknown or running outcome with 202 and the command,
	// so the client repeats the same command; a definite refusal keeps its
	// own status and an outage with no known outcome stays 503.
	pending := func(w http.ResponseWriter, o identity.CommitOutcome, err error, command identity.CommandID) bool {
		f, state, ok := confirmationPending(o, err, 0)
		if !ok {
			return false
		}
		observation := enableObservation(mfa.EnableResult{CommandID: command, Outcome: state})
		observation["commandID"] = command
		writeFailure(w, f, observation)
		return true
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) { writeFailure(w, classify(err), nil) }
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[otpStepUpState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (otpStepUpState, error) {
			s := otpStepUpState{}
			count := 0
			for name, values := range r.Header {
				if strings.EqualFold(name, "X-MFA-Variant") {
					count++
					if len(values) != 1 || values[0] != "step-up" {
						return s, identityhttp.ErrInvalidInput
					}
				}
			}
			if count != 1 {
				return s, identityhttp.ErrInvalidInput
			}
			if r.URL.Path != path || r.URL.EscapedPath() != r.URL.Path {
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
			keyMode := identityhttp.HeaderForbidden
			if !verify {
				keyMode = identityhttp.HeaderRequired
			}
			key, present, err := decoder.IdempotencyKey(r, keyMode)
			if err != nil || !verify && !present {
				return s, identityhttp.ErrInvalidInput
			}
			s.key = key
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			var cookiePresent bool
			s.bearer, cookiePresent, err = decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil || !cookiePresent {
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
			fields := []string{"factorID", "channel", "purpose"}
			if verify {
				fields = []string{"commandID", "factorID", "sendCommandID", "code", "purpose"}
			}
			if err != nil || len(body) != len(fields) {
				return s, identityhttp.ErrInvalidInput
			}
			text := map[string]string{}
			for _, name := range fields {
				raw, ok := body[name]
				var value string
				if !ok || len(raw) < 2 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
					return s, identityhttp.ErrInvalidInput
				}
				text[name] = value
			}
			s.purpose = auth.Purpose(text["purpose"])
			if !slices.Contains(c.Purposes, s.purpose) {
				return s, identityhttp.ErrInvalidInput
			}
			factor, err := identity.ParseCommandID(text["factorID"])
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.factor = mfa.FactorID(factor)
			if !verify {
				if text["channel"] != "email" {
					return s, identityhttp.ErrInvalidInput
				}
				return s, nil
			}
			if s.command, err = identity.ParseCommandID(text["commandID"]); err != nil || s.command == factor {
				return s, identityhttp.ErrInvalidInput
			}
			if s.send, err = identity.ParseCommandID(text["sendCommandID"]); err != nil || s.send == s.command || s.send == factor {
				return s, identityhttp.ErrInvalidInput
			}
			if s.code, err = auth.NewOneTimeCode(text["code"]); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s otpStepUpState) (otpStepUpState, error) {
			if verify {
				out, err := c.VerifyRate.AdmitIP(r.Context(), s.facts)
				if errors.Is(err, identityhttp.ErrRateLimited) {
					return s, enableFailure{status: 429, code: "rate_limited", retry: out.RetryAfter}
				}
				if err != nil || !out.Allowed {
					return s, identityhttp.ErrUnavailable
				}
			} else if err := rateError(c.SendRate.AdmitDeliveryIP(r.Context(), s.facts, operation)); err != nil {
				return s, err
			}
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
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)}, Action: authorization.Action(operation), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
			if !verify {
				s.sendReq = mfa.OtpSendRequest{TenantID: b.TenantID, FactorID: s.factor, Channel: delivery.ChannelEmail, Caller: caller, Origin: string(s.origin), Network: s.facts.ClientIP().String(), IdempotencyKey: s.key,
					StepUp: &mfa.OTPAuthenticatedStepUp{Session: s.bearer, CSRFToken: s.csrf, Purpose: s.purpose}}
				return s, nil
			}
			s.verifyReq = mfa.OtpVerifyRequest{TenantID: b.TenantID, CommandID: s.command, FactorID: s.factor, Code: s.code, Caller: caller, Origin: string(s.origin), Network: s.facts.ClientIP().String(),
				StepUp: &mfa.OTPAuthenticatedStepUp{Session: s.bearer, CSRFToken: s.csrf, Purpose: s.purpose, SendCommandID: s.send}}
			lifetime, until, err := c.Service.OTPStepUpRateSource(r.Context(), s.verifyReq)
			if err != nil {
				return s, err
			}
			if lifetime <= 0 || until.IsZero() || !c.Now().Before(until) || s.read.ValidateAt(c.Now()) != nil {
				return s, identityhttp.ErrUnavailable
			}
			// Quota uses the authenticated challenge interval, never a body
			// selected lifetime or a renewed expiry.
			s.lifetime, s.until = lifetime, until
			return s, nil
		},
		Admit: func(r *http.Request, s otpStepUpState) error {
			if !verify {
				if err := rateError(c.SendRate.AdmitDeliveryIdentifier(r.Context(), s.facts, identityhttp.AuthRateRequest{OperationID: operation, Identifier: string(s.user)})); err != nil {
					return err
				}
				if s.read.ValidateAt(c.Now()) != nil {
					return identityhttp.ErrUnavailable
				}
				return nil
			}
			out, err := c.VerifyRate.AdmitChallenge(r.Context(), s.facts, identityhttp.ChallengeVerificationRateRequest{OperationID: operation, UserID: s.user, ChallengeID: string(s.send), ChallengeLifetime: s.lifetime})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return enableFailure{status: 429, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || s.read.ValidateAt(c.Now()) != nil || !c.Now().Before(s.until) {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s otpStepUpState) {
			if s.read.ValidateAt(c.Now()) != nil || verify && !c.Now().Before(s.until) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if !verify {
				result, err := c.Service.OtpSend(r.Context(), s.sendReq)
				if pending(w, result.Outcome, err, result.CommandID) {
					return
				}
				observation := enableObservation(mfa.EnableResult{CommandID: result.CommandID, Outcome: result.Outcome})
				if err != nil || r.Context().Err() != nil {
					writeFailure(w, classify(err), observation)
					return
				}
				if result.Outcome != identity.CommitOutcomeCommitted || result.CommandID == "" || result.ChallengeID == "" {
					writeFailure(w, enableFailure{status: 503, code: "unavailable"}, observation)
					return
				}
				data, err := json.Marshal(map[string]any{"accepted": true, "commitOutcome": "committed", "commandID": result.CommandID, "challengeID": result.ChallengeID, "deliveryState": deliveryStateName(result.DeliveryState)})
				if err != nil {
					writeFailure(w, enableFailure{status: 503, code: "unavailable"}, observation)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
				return
			}
			result, err := c.Service.OtpVerify(r.Context(), s.verifyReq)
			if pending(w, result.Outcome, err, s.command) {
				return
			}
			observation := enableObservation(mfa.EnableResult{CommandID: s.command, Outcome: result.Outcome})
			if err != nil || r.Context().Err() != nil {
				writeFailure(w, classify(err), observation)
				return
			}
			proof := result.StepUpProof.Bindings()
			if result.Outcome == identity.CommitOutcomeCommitted && proof.Proof.ID == "" {
				// A replay of a committed verification never redelivers its
				// proof.
				writeFailure(w, enableFailure{status: 409, code: "replay"}, observation)
				return
			}
			b, bindingErr := s.read.Session.Bindings()
			if result.Outcome != identity.CommitOutcomeCommitted || bindingErr != nil || proof.Proof.ID != auth.ProofID(s.command) || proof.Proof.Tenant != string(s.facts.TenantID()) || proof.Proof.Subject != string(s.user) || proof.Proof.Method != "otp" || proof.Proof.Assurance != auth.AssuranceMultiFactor || proof.Proof.Purpose != s.purpose || proof.Action != string(s.purpose) || proof.SessionID != b.SessionID || proof.SessionVersion != b.Version || s.read.ValidateAt(c.Now()) != nil || !c.Now().Before(s.until) || c.Now().Add(identity.MaximumStampLead).Before(proof.Proof.IssuedAt) || !c.Now().Before(proof.Proof.ExpiresAt) {
				writeFailure(w, enableFailure{status: 503, code: "unavailable"}, observation)
				return
			}
			data, err := json.Marshal(map[string]any{"verified": true, "commitOutcome": "committed", "commandID": s.command, "proofID": proof.Proof.ID})
			if err != nil {
				writeFailure(w, enableFailure{status: 503, code: "unavailable"}, observation)
				return
			}
			defer clear(data)
			start := c.Now()
			writeSecretJSON(w, r, data, observation, func() bool {
				at := c.Now()
				return !at.Before(start) && at.Before(s.until) && at.Before(proof.Proof.ExpiresAt) && s.read.ValidateAt(at) == nil
			})
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

// deliveryStateName is the wire name of a queued delivery's state.
func deliveryStateName(state delivery.DeliveryState) string {
	if state == delivery.StateQueued {
		return "queued"
	}
	return "unknown"
}

// stepUpDispatch routes an OTP or security-key route's request by the value
// of its X-MFA-Variant header: no header goes to the login arm, one singleton
// "step-up" value goes to the step-up arm, and anything else, including a
// variant the route does not serve or an arm the feature did not configure, is
// refused 400 here. Each arm still refuses a variant it does not own, so a
// request never reaches an arm on the strength of the header alone.
// stepUpDispatch routes an absent X-MFA-Variant to the login arm, singleton
// "step-up" to the authenticated step-up arm and singleton "oauth" to the
// OAuth-origin login arm; anything else, or an unselected arm, is refused.
type stepUpDispatch struct{ login, stepup, oauth http.Handler }

func (h *stepUpDispatch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	present, variant := false, ""
	for name, values := range r.Header {
		if strings.EqualFold(name, "X-MFA-Variant") {
			if !present && len(values) == 1 {
				variant = values[0]
			} else {
				variant = ""
			}
			present = true
		}
	}
	selected := h.login
	if present {
		switch variant {
		case "step-up":
			selected = h.stepup
		case "oauth":
			selected = h.oauth
		default:
			selected = nil
		}
	}
	if selected == nil {
		writeVariantRefusal(w)
		return
	}
	selected.ServeHTTP(w, r)
}

// WithOperationMiddleware binds router-level operation middleware to every
// selected arm, so the dispatch keeps the same binder contract as a single
// completion handler.
func (h *stepUpDispatch) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if h == nil || h.login == nil && h.stepup == nil && h.oauth == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out := &stepUpDispatch{}
	var err error
	for _, arm := range []struct {
		from http.Handler
		to   *http.Handler
	}{{h.login, &out.login}, {h.stepup, &out.stepup}, {h.oauth, &out.oauth}} {
		if arm.from == nil {
			continue
		}
		if *arm.to, err = identityhttp.WithOperationMiddleware(arm.from, m); err != nil {
			return nil, err
		}
	}
	return out, nil
}
