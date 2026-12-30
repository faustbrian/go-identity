package otphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// EmailVerificationConfig selects the authenticated self-user, known-empty-MFA,
// pending-nonprimary email OTP profile. It selects no signin, primary replacement
// or pre-auth branch. Owners are borrowed and must honor bounded contexts and
// support concurrent calls. Source authenticates original possession, not renewed
// current validity. Native workflow admission remains mandatory on every mutation
// and independently authorizes historical recovery. Cookie, Origin, CSRFKeys,
// Device, policy revision and prompt Now are trusted deployment configuration.
// Send requires DeliveryRate and the existing scoped device cookie; completion
// and recovery require VerificationRate. Construction performs no IO.
type EmailVerificationConfig struct {
	Network          identityhttp.NetworkConfig
	Service          otp.EmailVerificationService
	Source           otp.EmailVerificationRateSource
	DeliveryRate     *identityhttp.AuthRateLimiter
	VerificationRate *identityhttp.ChallengeVerificationRateLimiter
	Cookie           session.CookiePolicy
	Origin           identityhttp.Origin
	CSRFKeys         []session.CSRFKey
	Device           session.BrowserDeviceConfig
	PolicyRevision   authorization.Revision
	Now              func() time.Time
	MaximumDuration  time.Duration
}

// Format redacts deployment key and owner custody.
func (EmailVerificationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otphttp.EmailVerificationConfig(redacted)"))
}

// MarshalJSON rejects implicit configuration export.
func (EmailVerificationConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText rejects implicit configuration export.
func (EmailVerificationConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// EmailVerificationRecovery is the existing code-free consuming-correlation
// shape. Native email recovery authenticates its distinct purpose and scope;
// shared wire fields do not make signin and verification interchangeable.
type EmailVerificationRecovery SigninRecovery

// EmailVerificationResponse describes an original issuance, verification or
// historical observation, never authentication. Verified is true only for a
// new successful native verification. Recovery never returns an address or
// session. Unknown/committed durability survives later disclosure failures.
type EmailVerificationResponse struct {
	Accepted       bool                       `json:"accepted"`
	Verified       bool                       `json:"verified"`
	CommandID      identity.CommandID         `json:"commandID,omitempty"`
	CommitOutcome  string                     `json:"commitOutcome"`
	AddressID      identity.IdentifierID      `json:"addressID,omitempty"`
	AddressVersion uint64                     `json:"addressVersion,omitempty"`
	Recovery       *EmailVerificationRecovery `json:"recovery,omitempty"`
	Error          string                     `json:"error,omitempty"`
}

type emailVerificationResponseKey struct{}
type emailVerificationHTTPState struct {
	facts          identityhttp.NetworkFacts
	flow           otp.SendFlow
	csrf           session.CSRFToken
	device         session.BrowserDevice
	address        identity.IdentifierID
	origin         identity.CommandID
	version        uint64
	key            identity.IdempotencyKey
	send           identity.CommandID
	code           auth.OneTimeCode
	recovery       otp.EmailVerifyRecovery
	changeRecovery otp.EmailChangeRecovery
	user           identity.UserID
	caller         authorization.DecisionContext
	out            *EmailVerificationResponse
	challenge      emailOTPChallenge
}

// Private projection checks share transport mechanics, not workflow authority.
type emailOTPChallenge struct {
	identifier                             identity.IdentifierID
	identifierVersion, verificationVersion uint64
	lifetime                               time.Duration
}

func (emailVerificationHTTPState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otphttp.emailVerificationHTTPState(redacted)"))
}
func (emailVerificationHTTPState) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (emailVerificationHTTPState) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// NewEmailVerificationSendHandler constructs cookie/CSRF-protected POST
// /v1/otp/send with closed flowID/addressID/addressVersion JSON and exactly one
// Idempotency-Key. Purpose/channel are fixed; no mailbox, user, actor, policy or
// factor override is accepted. Native original-key source precedes budgets.
func NewEmailVerificationSendHandler(c EmailVerificationConfig) (http.Handler, error) {
	return newEmailVerificationHandler(c, 0, nil)
}

// NewEmailVerifyHandler constructs POST /v1/otp/email-verify with exact original
// flowID/sendCommandID/code, cookie, Origin and stored synchronizer. It meters
// one new logical submission. Idempotency-Key and identity overrides deny.
func NewEmailVerifyHandler(c EmailVerificationConfig) (http.Handler, error) {
	return newEmailVerificationHandler(c, 1, nil)
}

// NewEmailVerifyRecoveryHandler constructs code-free POST
// /v1/otp/email-verify/recover. Original possession and CSRF are required even
// after the original session ceases to be executable. Only current authorized
// native metadata is returned; no mutation, comparison or credential delivery.
func NewEmailVerifyRecoveryHandler(c EmailVerificationConfig) (http.Handler, error) {
	return newEmailVerificationHandler(c, 2, nil)
}

func newEmailVerificationHandler(c EmailVerificationConfig, mode int, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newEmailOTPHandler(c, nil, mode, m)
}

func newEmailOTPHandler(c EmailVerificationConfig, change *EmailChangeConfig, mode int, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	owners := !nilOwner(c.Service) && !nilOwner(c.Source)
	requestRate := c.DeliveryRate.Configured()
	if change != nil {
		owners = !nilOwner(change.Service) && !nilOwner(change.Source)
		requestRate = change.RequestRate.Configured()
	}
	if mode < 0 || mode > 2 || !owners || c.PolicyRevision == 0 || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || len(c.CSRFKeys) < 1 || len(c.CSRFKeys) > 16 || mode == 0 && !requestRate || mode != 0 && !c.VerificationRate.Configured() {
		return nil, identityhttp.ErrInvalidInput
	}
	keys := make(map[uint32]session.CSRFKey, len(c.CSRFKeys))
	for _, key := range c.CSRFKeys {
		if key.Version() == 0 || keys[key.Version()].Version() != 0 {
			return nil, identityhttp.ErrInvalidInput
		}
		keys[key.Version()] = key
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
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	var devices *session.BrowserDeviceCodec
	if mode == 0 {
		devices, err = session.NewBrowserDeviceCodec(c.Device)
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	paths := [...]string{"/v1/otp/send", "/v1/otp/email-verify", "/v1/otp/email-verify/recover"}
	actions := [...]authorization.Action{"identity.otp.send", "identity.otp.email-verify", "identity.otp.email-verify.recover"}
	if change != nil {
		paths = [3]string{"/v1/otp/email-change-request", "/v1/otp/email-change-confirm", "/v1/otp/email-change-confirm/recover"}
		actions = [3]authorization.Action{"identity.otp.email-change-request", "identity.otp.email-change-confirm", "identity.otp.email-change-confirm.recover"}
	}
	response := func(r *http.Request) *EmailVerificationResponse {
		if out, ok := r.Context().Value(emailVerificationResponseKey{}).(*EmailVerificationResponse); ok {
			return out
		}
		return &EmailVerificationResponse{CommitOutcome: "none"}
	}
	write := func(w http.ResponseWriter, r *http.Request, status int, code string) {
		out := response(r)
		out.Error = code
		if code != "" {
			out.Accepted, out.Verified, out.AddressID, out.AddressVersion = false, false, "", 0
		}
		var response any = out
		if change != nil {
			var recovery *EmailChangeRecovery
			if out.Recovery != nil {
				v := EmailChangeRecovery(*out.Recovery)
				recovery = &v
			}
			response = EmailChangeResponse{Accepted: out.Accepted, Changed: out.Verified, CommandID: out.CommandID, CommitOutcome: out.CommitOutcome, AddressID: out.AddressID, AddressVersion: out.AddressVersion, Recovery: recovery, Error: out.Error}
		}
		data, err := json.Marshal(response)
		if err != nil || len(data) > 16384 {
			status, data = 503, []byte(`{"error":"unavailable"}`)
		}
		w.WriteHeader(status)
		_, _ = w.Write(append(data, '\n'))
	}
	failure := func(err error) signinFailure {
		var f signinFailure
		if errors.As(err, &f) {
			return f
		}
		var denied identity.ForbiddenError
		var proofDenied identity.ProofDeniedError
		var conflict identity.ConflictError
		var invalid identity.InvalidInputError
		switch {
		// A stale or expired session, which the native send preparation
		// refuses with ProofDeniedError, is a definite refusal, not an outage.
		case errors.As(err, &denied), errors.As(err, &proofDenied), errors.Is(err, session.ErrCSRFDenied):
			return signinFailure{status: 403, code: "denied"}
		case errors.As(err, &conflict):
			return signinFailure{status: 409, code: "conflict"}
		case errors.As(err, &invalid), errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, otp.ErrInvalidAttempt):
			return signinFailure{status: 400, code: "invalid_request"}
		}
		return signinFailure{status: 503, code: "unavailable"}
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		f := failure(err)
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		write(w, r, f.status, f.code)
	}
	replay, _ := c.Service.(KeyedEmailVerificationSendReplayer)
	asSend := func(s emailVerificationHTTPState) otp.EmailVerificationSendRequest {
		return otp.EmailVerificationSendRequest{TenantID: s.facts.TenantID(), UserID: s.user, AddressID: s.address, AddressVersion: s.version, Caller: s.caller, Flow: s.flow, Network: s.facts.ClientIP().String(), Device: s.device.DeviceID(), IdempotencyKey: s.key}
	}
	asVerify := func(s emailVerificationHTTPState) otp.EmailVerifyRequest {
		return otp.EmailVerifyRequest{TenantID: s.facts.TenantID(), UserID: s.user, Caller: s.caller, Flow: s.flow, SendCommandID: s.send, Code: s.code}
	}
	asChangeRequest := func(s emailVerificationHTTPState) otp.EmailChangeRequest {
		return otp.EmailChangeRequest{TenantID: s.facts.TenantID(), UserID: s.user, OriginCommandID: s.origin, AddressID: s.address, Caller: s.caller, Flow: s.flow, Network: s.facts.ClientIP().String(), Device: s.device.DeviceID(), IdempotencyKey: s.key}
	}
	asChangeConfirm := func(s emailVerificationHTTPState) otp.EmailChangeConfirmRequest {
		return otp.EmailChangeConfirmRequest{TenantID: s.facts.TenantID(), UserID: s.user, Caller: s.caller, Flow: s.flow, SendCommandID: s.send, Code: s.code}
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[emailVerificationHTTPState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (s emailVerificationHTTPState, err error) {
			s.out = response(r)
			if r.URL.Path != paths[mode] || r.URL.EscapedPath() != r.URL.Path {
				return s, signinFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, signinFailure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			if _, _, err = decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			policy := identityhttp.HeaderForbidden
			if mode == 0 {
				policy = identityhttp.HeaderRequired
			}
			s.key, _, err = decoder.IdempotencyKey(r, policy)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return s, signinFailure{status: 421, code: "misdirected_request"}
			}
			if s.facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			s.csrf, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, signinFailure{status: 403, code: "origin_or_csrf_denied"}
			}
			bearer, present, err := decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, signinFailure{status: 403, code: "denied"}
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			var flowID string
			switch mode {
			case 0:
				selected := map[string]any{"flowID": &flowID, "addressID": &s.address, "addressVersion": &s.version}
				if change != nil {
					selected = map[string]any{"flowID": &flowID, "addressID": &s.address, "originCommandID": &s.origin}
				}
				if !recoveryFields(fields, selected) {
					return s, identityhttp.ErrInvalidInput
				}
				device, found, err := decoder.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
				if err != nil || !found {
					return s, identityhttp.ErrInvalidInput
				}
				s.device, err = devices.Resolve(r.Context(), c.Now(), s.facts.TenantID(), string(c.Origin), device.Token())
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
			case 1:
				var code string
				if !recoveryFields(fields, map[string]any{"flowID": &flowID, "sendCommandID": &s.send, "code": &code}) {
					return s, identityhttp.ErrInvalidInput
				}
				s.code, err = auth.NewOneTimeCode(code)
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
			case 2:
				var wire map[string]json.RawMessage
				if !recoveryFields(fields, map[string]any{"flowID": &flowID, "recovery": &wire}) {
					return s, identityhttp.ErrInvalidInput
				}
				b, err := decodeSigninRecovery(wire)
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				if change != nil {
					s.changeRecovery, err = otp.NewEmailChangeRecovery(otp.CheckRecoveryBindings(b))
				} else {
					s.recovery, err = otp.NewEmailVerifyRecovery(otp.CheckRecoveryBindings(b))
				}
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			s.flow, err = otp.NewSessionSendFlow(flowID, bearer)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s emailVerificationHTTPState) (emailVerificationHTTPState, error) {
			if mode != 0 {
				if err := signinRateError(c.VerificationRate.AdmitIP(r.Context(), s.facts)); err != nil {
					return s, err
				}
			}
			var original session.Session
			var err error
			if change != nil {
				original, err = change.Source.EmailChangeSession(r.Context(), s.facts.TenantID(), s.flow)
			} else {
				original, err = c.Source.EmailVerificationSession(r.Context(), s.facts.TenantID(), s.flow)
			}
			if err != nil {
				return s, err
			}
			b, err := original.Bindings()
			if err != nil || b.TenantID != s.facts.TenantID() || b.Authentication.Kind != session.AuthenticationVerified || b.UserID == "" {
				return s, identityhttp.ErrUnavailable
			}
			flowKind, flowID, _, _ := s.flow.Bindings()
			if flowKind != otp.FlowAuthorizationAuthenticatedSession || b.SessionID != flowID {
				return s, identityhttp.ErrUnavailable
			}
			state := original.CSRFState()
			binding, err := state.Bindings()
			if err != nil {
				return s, signinFailure{status: 403, code: "denied"}
			}
			if state.Check(session.CSRFBinding{TenantID: b.TenantID, SessionID: b.SessionID, SessionVersion: b.Version}, s.csrf, keys[binding.KeyVersion]) != nil {
				return s, signinFailure{status: 403, code: "denied"}
			}
			s.user = b.UserID
			s.caller = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)}, Action: actions[mode], Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
			if mode == 1 {
				if change != nil {
					request := asChangeConfirm(s)
					if request.Validate() != nil {
						return s, identityhttp.ErrInvalidInput
					}
					original, err := change.Source.EmailChangeChallenge(r.Context(), request)
					if err != nil {
						return s, err
					}
					target, err := original.Target.Bindings()
					if err != nil || original.UserID != s.user {
						return s, identityhttp.ErrUnavailable
					}
					s.challenge = emailOTPChallenge{target.IdentifierID, target.IdentifierVersion, target.VerificationVersion, original.Lifetime}
				} else {
					request := asVerify(s)
					if request.Validate() != nil {
						return s, identityhttp.ErrInvalidInput
					}
					original, err := c.Source.EmailVerificationChallenge(r.Context(), request)
					if err != nil {
						return s, err
					}
					target, err := original.Target.Bindings()
					if err != nil || original.UserID != s.user {
						return s, identityhttp.ErrUnavailable
					}
					s.challenge = emailOTPChallenge{target.IdentifierID, target.IdentifierVersion, target.VerificationVersion, original.Lifetime}
				}
			}
			return s, nil
		},
		Admit: func(r *http.Request, s emailVerificationHTTPState) error {
			if mode == 0 {
				if change != nil {
					request := asChangeRequest(s)
					if request.Validate() != nil {
						return identityhttp.ErrInvalidInput
					}
					destination, err := change.Source.EmailChangeSendDestination(r.Context(), request)
					if err != nil {
						return err
					}
					if destination.Value() == "" {
						return identityhttp.ErrUnavailable
					}
					return signinRateError(change.RequestRate.Admit(r.Context(), s.facts, identityhttp.KeyedSecretRateRequest{OperationID: string(actions[0]), UserID: s.user, IdempotencyKey: s.key}))
				}
				request := asSend(s)
				if request.Validate() != nil {
					return identityhttp.ErrInvalidInput
				}
				// Every send pays the IP bucket before the destination
				// lookup, the replay probe and Send, so replays stay
				// throttled and an IP flood reaches none of them; only the
				// session read in Authenticate runs first. An exact keyed
				// replay of a committed send only returns its immutable
				// receipt, so it skips the destination and subject buckets.
				// A probe error or any other answer pays them as a new send
				// does.
				if err := signinRateError(c.DeliveryRate.AdmitDeliveryIP(r.Context(), s.facts, "identity.otp.send")); err != nil {
					return err
				}
				destination, err := c.Source.EmailVerificationSendDestination(r.Context(), request)
				if err != nil {
					return err
				}
				if replay != nil {
					if replayed, err := replay.KeyedEmailVerificationSendReplay(r.Context(), request); err == nil && replayed {
						return nil
					}
				}
				return signinRateError(c.DeliveryRate.AdmitDeliveryDestination(r.Context(), s.facts, identityhttp.AuthRateRequest{OperationID: "identity.otp.send", Identifier: destination.Value(), UserID: s.user}))
			}
			if mode == 2 {
				if change != nil {
					return (otp.EmailChangeRecoveryRequest{TenantID: s.facts.TenantID(), UserID: s.user, Caller: s.caller, Flow: s.flow, Recovery: s.changeRecovery}).Validate()
				}
				return (otp.EmailVerifyRecoveryRequest{TenantID: s.facts.TenantID(), UserID: s.user, Caller: s.caller, Flow: s.flow, Recovery: s.recovery}).Validate()
			}
			return signinRateError(c.VerificationRate.AdmitChallenge(r.Context(), s.facts, identityhttp.ChallengeVerificationRateRequest{OperationID: string(actions[1]), UserID: s.user, ChallengeID: string(s.send), ChallengeLifetime: s.challenge.lifetime}))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s emailVerificationHTTPState) {
			s.out.CommitOutcome = "unknown"
			if mode == 0 {
				var result otp.SendResult
				var err error
				if change != nil {
					result, err = change.Service.EmailChangeRequest(r.Context(), asChangeRequest(s))
				} else {
					result, err = c.Service.SendEmailVerification(r.Context(), asSend(s))
				}
				s.out.CommitOutcome = outcome(result.Outcome)
				if result.CommandID != "" {
					// Only a validated owner command is named; a malformed one
					// may follow a commit, so the outcome stays unknown.
					if _, e := identity.ParseCommandID(string(result.CommandID)); e != nil {
						s.out.CommitOutcome = "unknown"
						reject(w, r, identityhttp.ErrUnavailable)
						return
					}
					s.out.CommandID = result.CommandID
				}
				if err != nil {
					reject(w, r, err)
					return
				}
				if result.Outcome != identity.CommitOutcomeCommitted {
					reject(w, r, signinFailure{status: 409, code: "in_progress", retry: result.RetryAfter})
					return
				}
				// Completion needs the send command, so a commit without one
				// is not an acceptance the client can use.
				if s.out.CommandID == "" {
					s.out.CommitOutcome = "unknown"
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				s.out.Accepted = true
				write(w, r, 202, "")
				return
			}
			var result otp.EmailVerifyResult
			var err error
			if change != nil {
				var actual otp.EmailChangeResult
				if mode == 1 {
					actual, err = change.Service.EmailChangeConfirm(r.Context(), asChangeConfirm(s))
				} else {
					actual, err = change.Service.RecoverEmailChange(r.Context(), otp.EmailChangeRecoveryRequest{TenantID: s.facts.TenantID(), UserID: s.user, Caller: s.caller, Flow: s.flow, Recovery: s.changeRecovery})
				}
				// Common private response bookkeeping only; these values never
				// enter the verification workflow or establish interchangeable proof.
				result = otp.EmailVerifyResult{CommandID: actual.CommandID, Outcome: actual.Outcome, Address: actual.Address, Replayed: actual.Replayed, RetryAfter: actual.RetryAfter}
				if b, e := actual.Recovery.Bindings(); e == nil {
					result.Recovery, _ = otp.NewEmailVerifyRecovery(b)
				}
			} else if mode == 1 {
				result, err = c.Service.EmailVerify(r.Context(), asVerify(s))
			} else {
				result, err = c.Service.RecoverEmailVerify(r.Context(), otp.EmailVerifyRecoveryRequest{TenantID: s.facts.TenantID(), UserID: s.user, Caller: s.caller, Flow: s.flow, Recovery: s.recovery})
			}
			if mode == 2 {
				// Recovery names only the caller's validated original, never
				// the owner's command or correlation.
				original, _ := s.recovery.Bindings()
				if change != nil {
					original, _ = s.changeRecovery.Bindings()
				}
				s.out.CommandID, s.out.Recovery = original.Attempt.CommandID, emailVerificationRecovery(original)
				observed, e := result.Recovery.Bindings()
				if e != nil || observed != original || result.CommandID != original.Attempt.CommandID || !result.Replayed || result.Address != (identity.IdentifierProjection{}) || err != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				s.out.CommitOutcome = outcome(result.Outcome)
				if result.Outcome != identity.CommitOutcomeCommitted && result.Outcome != identity.CommitOutcomeNotCommitted {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				write(w, r, 200, "")
				return
			}
			// Completion names its attempt command only once it parses, and
			// projects only the recovery that correlates that attempt with
			// the submitted send.
			s.out.CommitOutcome = outcome(result.Outcome)
			if result.CommandID != "" {
				if _, e := identity.ParseCommandID(string(result.CommandID)); e != nil {
					s.out.CommitOutcome = "unknown"
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				s.out.CommandID = result.CommandID
				if b, e := result.Recovery.Bindings(); e == nil && b.Attempt.CommandID == result.CommandID && b.SendCommandID == s.send && b.Attempt.TenantID == s.facts.TenantID() {
					s.out.Recovery = emailVerificationRecovery(b)
				}
			}
			if err != nil {
				reject(w, r, err)
				return
			}
			view, e := result.Address.Bindings()
			target := s.challenge
			if e != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Replayed || view.TenantID != s.facts.TenantID() || view.UserID != s.user || !view.Verified || view.Primary != (change != nil) || view.IdentifierID != target.identifier || view.IdentifierVersion != target.identifierVersion+1 || view.VerificationVersion != target.verificationVersion+1 || s.out.Recovery == nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			s.out.Verified, s.out.AddressID, s.out.AddressVersion = true, view.IdentifierID, view.IdentifierVersion
			write(w, r, 200, "")
		},
	})
	if err != nil {
		return nil, err
	}
	return &emailVerificationPipeline{pipeline: pipeline}, nil
}

func emailVerificationRecovery(b otp.CheckRecoveryBindings) *EmailVerificationRecovery {
	return &EmailVerificationRecovery{SendCommandID: b.SendCommandID, Attempt: SigninAttempt{CommandID: b.Attempt.CommandID, TenantID: b.Attempt.TenantID, AttemptID: string(b.Attempt.AttemptID), Fingerprint: string(b.Attempt.Fingerprint), FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion}, ExpectedVersion: b.ExpectedVersion, DigestKeyVersion: b.DigestKeyVersion, ScopeDigest: b.ScopeDigest}
}

type emailVerificationPipeline struct{ pipeline http.Handler }

func (p *emailVerificationPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &emailVerificationPipeline{pipeline: h}, nil
}
func (p *emailVerificationPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), emailVerificationResponseKey{}, &EmailVerificationResponse{CommitOutcome: "none"}))
	}
	(&signinPipeline{pipeline: p.pipeline}).ServeHTTP(w, r)
}

// KeyedEmailVerificationSendReplayer is the optional read-only probe of a
// native email verification Send owner. It reports true only when the
// request's idempotency key maps, under the same intent, user and original
// session flow, to a committed send whose replay can never issue anything
// new. The handler charges the IP bucket first, then skips only the
// destination and subject buckets for that exact replay; Send still replays
// and authenticates the original request itself.
type KeyedEmailVerificationSendReplayer interface {
	KeyedEmailVerificationSendReplay(context.Context, otp.EmailVerificationSendRequest) (bool, error)
}
