package otphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// PasswordResetConfig explicitly selects sessionless email-code recovery. Service
// and Source must borrow the same selected native owner. Native authority jointly
// consumes the original browser, code and hidden reset capability with canonical
// password replacement and required session revocation. No reset route signs in.
// Exact HTTPS Origin protects this preauth CSRF profile; no session synchronizer
// is accepted. Cookie/device must match original initiation. All owners and Now
// are concurrency-safe and honor bounded contexts. Construction performs no IO.
type PasswordResetConfig struct {
	Network         identityhttp.NetworkConfig
	Service         otp.PasswordResetService
	Source          otp.PasswordResetSourceService
	DeliveryRate    *identityhttp.AuthRateLimiter
	CompletionRate  *identityhttp.ChallengeVerificationRateLimiter
	Origin          identityhttp.Origin
	Cookie          session.CookiePolicy
	Device          session.BrowserDeviceConfig
	Address         email.AddressPolicy
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format redacts borrowed owners and deployment custody.
func (PasswordResetConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otphttp.PasswordResetConfig(redacted)"))
}

// MarshalJSON rejects implicit deployment export.
func (PasswordResetConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText rejects implicit deployment export and map-key serialization.
func (PasswordResetConfig) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// PasswordResetRecovery is original code-free correlation, not authority or a
// replacement attempt. The native owner authenticates every field against its
// original journal and current disclosure policy.
type PasswordResetRecovery SigninRecovery

// PasswordResetResponse contains only original status. Completed is true only
// for a successful consuming call, never historical recovery. Unknown is not
// rollback. No cookie, code, hidden capability, password or user is returned.
type PasswordResetResponse struct {
	Completed         bool                   `json:"completed"`
	CommandID         identity.CommandID     `json:"commandID,omitempty"`
	CommitOutcome     string                 `json:"commitOutcome"`
	CredentialVersion uint64                 `json:"credentialVersion,omitempty"`
	SessionsRevoked   bool                   `json:"sessionsRevoked,omitempty"`
	Recovery          *PasswordResetRecovery `json:"recovery,omitempty"`
	Error             string                 `json:"error,omitempty"`
}

// This private selection changes the request's fixed purpose at construction,
// not by translating an already admitted signin command or caller field.
type passwordResetSendSelection struct{ otp.PasswordResetService }

// NewPasswordResetSendHandler constructs POST /v1/otp/send with closed
// flowID/email, header-only idempotency, original browser and signed device.
// It selects no signin fallback; acceptance includes indistinguishable native
// suppression and never establishes recipient existence or delivery.
func NewPasswordResetSendHandler(c PasswordResetConfig) (http.Handler, error) {
	if nilOwner(c.Service) {
		return nil, identityhttp.ErrInvalidInput
	}
	return newSigninSendHandler(EmailSigninSendConfig{Network: c.Network, Service: &passwordResetSendSelection{c.Service}, Rate: c.DeliveryRate, Origin: c.Origin, FlowCookie: c.Cookie, Device: c.Device, Address: c.Address, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, TargetID: "identity.otp.password-reset", Now: c.Now, MaximumDuration: c.MaximumDuration}, nil, nil)
}

// NewPasswordResetHandler constructs POST /v1/otp/password-reset. Closed JSON
// accepts flowID/sendCommandID/code/newPassword only. Original source custody
// supplies completion budgets; only the native owner can consume/replace/revoke.
func NewPasswordResetHandler(c PasswordResetConfig) (http.Handler, error) {
	return newPasswordResetHandler(c, false, nil)
}

// NewPasswordResetRecoveryHandler constructs code-free POST
// /v1/otp/password-reset/recover. No live source lookup, code/password, challenge
// debit, execution retry, renewed custody or session issuance occurs here.
func NewPasswordResetRecoveryHandler(c PasswordResetConfig) (http.Handler, error) {
	return newPasswordResetHandler(c, true, nil)
}

type passwordResetAttempt struct {
	out      PasswordResetResponse
	password primitive.Secret
}
type passwordResetAttemptKey struct{}
type passwordResetInput struct {
	facts    identityhttp.NetworkFacts
	flow     otp.SendFlow
	send     identity.CommandID
	code     auth.OneTimeCode
	device   session.BrowserDevice
	caller   authorization.DecisionContext
	recovery otp.PasswordResetRecovery
	rate     identityhttp.ChallengeVerificationRateRequest
	attempt  *passwordResetAttempt
}

// Only closure-held request custody enters middleware; formatting cannot walk
// the raw code, original cookie, hidden rate subject or borrowed password.
type passwordResetState struct{ read func() *passwordResetInput }

func newPasswordResetHandler(c PasswordResetConfig, recovery bool, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if nilOwner(c.Service) || !recovery && nilOwner(c.Source) || !c.CompletionRate.Configured() || c.PolicyRevision == 0 || c.ActorID == "" || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil || cookie.Name != "__Host-identity_flow" {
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
	var devices *session.BrowserDeviceCodec
	if !recovery {
		devices, err = session.NewBrowserDeviceCodec(c.Device)
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	path, action := "/v1/otp/password-reset", authorization.Action("identity.otp.password-reset")
	if recovery {
		path += "/recover"
	}
	caller := func(tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Action: action, Resource: authorization.Resource{Type: "identity.user"}}}
	}
	// An empty resource ID is deliberate: only native original-source discovery
	// may supply the user. Validate the rest without inventing account authority.
	probe := caller("configuration")
	probe.Request.Resource.ID = "configuration"
	if probe.Validate() != nil || !validActorID(c.ActorID) {
		return nil, identityhttp.ErrInvalidInput
	}
	attempt := func(r *http.Request) *passwordResetAttempt {
		if a, ok := r.Context().Value(passwordResetAttemptKey{}).(*passwordResetAttempt); ok {
			return a
		}
		return &passwordResetAttempt{out: PasswordResetResponse{CommitOutcome: "none"}}
	}
	write := func(w http.ResponseWriter, r *http.Request, status int) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(attempt(r).out)
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		f := signinFailure{status: 503, code: "unavailable"}
		var specific signinFailure
		var denied identity.ForbiddenError
		var conflict identity.ConflictError
		var invalid identity.InvalidInputError
		switch {
		case errors.As(err, &specific):
			f = specific
		case errors.As(err, &denied):
			f = signinFailure{status: 403, code: "denied"}
		case errors.As(err, &conflict):
			f = signinFailure{status: 409, code: "conflict"}
		case errors.As(err, &invalid), errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, otp.ErrInvalidAttempt):
			f = signinFailure{status: 400, code: "invalid_request"}
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		a := attempt(r)
		a.out.Completed, a.out.SessionsRevoked, a.out.CredentialVersion = false, false, 0
		a.out.Error = f.code
		write(w, r, f.status)
	}
	p, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[passwordResetState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (passwordResetState, error) {
			s := &passwordResetInput{attempt: attempt(r)}
			state := passwordResetState{read: func() *passwordResetInput { return s }}
			if r.URL.Path != path || r.URL.EscapedPath() != r.URL.Path {
				return state, signinFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return state, signinFailure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return state, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-CSRF-Token") {
					return state, identityhttp.ErrInvalidInput
				}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			var err error
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return state, signinFailure{status: 421, code: "misdirected_request"}
			}
			if s.facts.Scheme() != "https" {
				return state, identityhttp.ErrInvalidInput
			}
			if _, err := origin.Check(r); err != nil {
				return state, signinFailure{status: 403, code: "origin_denied"}
			}
			browser, found, err := decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil || !found {
				return state, signinFailure{status: 403, code: "denied"}
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			var flowID string
			if recovery {
				var wire map[string]json.RawMessage
				if !recoveryFields(fields, map[string]any{"flowID": &flowID, "recovery": &wire}) {
					return state, identityhttp.ErrInvalidInput
				}
				b, err := decodeSigninRecovery(wire)
				if err != nil {
					return state, identityhttp.ErrInvalidInput
				}
				s.recovery, err = otp.NewPasswordResetRecovery(otp.CheckRecoveryBindings(b))
				if err != nil || b.Attempt.TenantID != s.facts.TenantID() {
					return state, identityhttp.ErrInvalidInput
				}
			} else {
				var code, password string
				if !recoveryFields(fields, map[string]any{"flowID": &flowID, "sendCommandID": &s.send, "code": &code, "newPassword": &password}) || len(password) == 0 || len(password) > 1<<20 {
					return state, identityhttp.ErrInvalidInput
				}
				if _, err := identity.ParseCommandID(string(s.send)); err != nil {
					return state, identityhttp.ErrInvalidInput
				}
				s.code, err = auth.NewOneTimeCode(code)
				if err != nil {
					return state, identityhttp.ErrInvalidInput
				}
				s.attempt.password, err = primitive.NewSecret([]byte(password))
				if err != nil {
					return state, identityhttp.ErrInvalidInput
				}
				device, found, err := decoder.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
				if err != nil || !found {
					return state, identityhttp.ErrInvalidInput
				}
				s.device, err = devices.Resolve(r.Context(), c.Now(), s.facts.TenantID(), string(c.Origin), device.Token())
				if err != nil {
					return state, identityhttp.ErrInvalidInput
				}
			}
			id, err := identity.ParsePreAuthTransactionID(flowID)
			if err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			s.flow, err = otp.NewPreAuthSendFlow(id, browser)
			if err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			s.caller = caller(s.facts.TenantID())
			return state, nil
		},
		Authenticate: func(r *http.Request, state passwordResetState) (passwordResetState, error) {
			s := state.read()
			if err := signinRateError(c.CompletionRate.AdmitIP(r.Context(), s.facts)); err != nil {
				return state, err
			}
			if recovery {
				return state, nil
			}
			user, challenge, lifetime, err := c.Source.PasswordResetCompletionRateSource(r.Context(), s.facts.TenantID(), s.flow, s.send, s.caller)
			if err != nil {
				return state, err
			}
			if user == "" || challenge != string(s.send) || lifetime < time.Second || lifetime > 10*time.Minute || lifetime%time.Microsecond != 0 {
				return state, identityhttp.ErrUnavailable
			}
			s.rate = identityhttp.ChallengeVerificationRateRequest{OperationID: "identity.otp.password-reset", UserID: user, ChallengeID: challenge, ChallengeLifetime: lifetime}
			return state, nil
		},
		Admit: func(r *http.Request, state passwordResetState) error {
			if recovery {
				return nil
			}
			return signinRateError(c.CompletionRate.AdmitChallenge(r.Context(), state.read().facts, state.read().rate))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, state passwordResetState) {
			s := state.read()
			a := s.attempt
			a.out.CommitOutcome = "unknown"
			var result otp.PasswordResetResult
			var err error
			if recovery {
				result, err = c.Service.RecoverPasswordReset(r.Context(), otp.PasswordResetRecoveryRequest{TenantID: s.facts.TenantID(), Caller: s.caller, Flow: s.flow, Recovery: s.recovery})
			} else {
				if !c.Now().Before(s.device.ExpiresAt()) {
					reject(w, r, identityhttp.ErrInvalidInput)
					return
				}
				result, err = c.Service.PasswordReset(r.Context(), otp.PasswordResetRequest{TenantID: s.facts.TenantID(), Caller: s.caller, Flow: s.flow, SendCommandID: s.send, Code: s.code, NewPassword: a.password, Network: s.facts.ClientIP().String(), Device: s.device.DeviceID()})
			}
			if result.Outcome != 0 {
				a.out.CommitOutcome = outcome(result.Outcome)
			}
			b, bindingErr := result.Recovery.Bindings()
			valid := bindingErr == nil && b.Attempt.TenantID == s.facts.TenantID() && b.Attempt.CommandID == result.CommandID
			if recovery {
				original, _ := s.recovery.Bindings()
				valid = valid && b == original
			} else {
				valid = valid && b.SendCommandID == s.send
			}
			if !valid {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			a.out.CommandID = result.CommandID
			wire := PasswordResetRecovery(*emailVerificationRecovery(b))
			a.out.Recovery = &wire
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if err != nil {
				reject(w, r, err)
				return
			}
			if result.Outcome == identity.CommitOutcomeInProgress {
				reject(w, r, signinFailure{status: 409, code: "in_progress", retry: result.RetryAfter})
				return
			}
			if result.Outcome == identity.CommitOutcomeConflict {
				reject(w, r, signinFailure{status: 409, code: "conflict"})
				return
			}
			if recovery && result.Outcome == identity.CommitOutcomeNotCommitted {
				write(w, r, 200)
				return
			}
			if result.Outcome != identity.CommitOutcomeCommitted || result.CredentialID == "" || result.CredentialVersion == 0 || result.CredentialAuthorityVersion == 0 || !result.SessionsRevoked {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if !recovery {
				a.out.Completed = true
			}
			a.out.CredentialVersion, a.out.SessionsRevoked = result.CredentialVersion, result.SessionsRevoked
			write(w, r, 200)
		},
	})
	if err != nil {
		return nil, err
	}
	return &passwordResetPipeline{pipeline: p}, nil
}

type passwordResetPipeline struct{ pipeline http.Handler }

func (p *passwordResetPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	h, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &passwordResetPipeline{pipeline: h}, nil
}
func (p *passwordResetPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := &passwordResetAttempt{out: PasswordResetResponse{CommitOutcome: "none"}}
	defer func() { a.password.Destroy() }()
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), passwordResetAttemptKey{}, a))
	}
	(&signinPipeline{pipeline: p.pipeline}).ServeHTTP(w, r)
}
