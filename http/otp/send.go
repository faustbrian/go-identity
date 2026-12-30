package otphttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
)

// EmailSigninSendConfig explicitly selects public pre-auth email signin Send.
// Network, Device and Address are validated/copied. Service and Rate are
// borrowed concurrency-safe owners honoring bounded contexts. Service must own
// primary flow authentication, counted risk/IP/device/identifier admission,
// durable idempotency and issuance/suppression; this transport replaces none.
// FlowCookie must be __Host-identity_flow. Device uses the same dedicated
// configuration as selected initiation; Send never creates missing custody.
// ActorID, positive PolicyRevision and TargetID are trusted deployment values,
// not user/tenant identity. Now is a prompt trusted concurrency-safe clock;
// MaximumDuration is 1ms..30s and never extends an inbound deadline. Other
// channels, purposes, authenticated sessions and MFA are not selected here.
type EmailSigninSendConfig struct {
	// Captcha explicitly selects token-required native Send. Nil preserves the
	// ordinary wire; when selected no error falls back to Service.Send.
	Captcha         SendCaptchaService
	Network         identityhttp.NetworkConfig
	Service         otp.Service
	Rate            *identityhttp.AuthRateLimiter
	Origin          identityhttp.Origin
	FlowCookie      session.CookiePolicy
	Device          session.BrowserDeviceConfig
	Address         email.AddressPolicy
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	TargetID        string
	Now             func() time.Time
	MaximumDuration time.Duration
}

// SendCaptchaService is the selected native one-use CAPTCHA Send owner. Empty
// locales keeps its configured delivery language. Implementations must
// preserve the original request and bound all work by ctx.
//
// CaptchaRejected reports whether a Send error is the owner's definite
// provider rejection whose idempotency key is usable again at once.
type SendCaptchaService interface {
	SendWithLocalesAndCaptcha(context.Context, otp.SendRequest, []string, []byte) (otp.SendResult, error)
	CaptchaRejected(error) bool
}

// Format redacts runtime composition and retained key policy.
func (EmailSigninSendConfig) Format(s fmt.State, _ rune) {
	io.WriteString(s, "otphttp.EmailSigninSendConfig(redacted)")
}

// MarshalJSON denies implicit runtime configuration export.
func (EmailSigninSendConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText denies implicit runtime configuration export.
func (EmailSigninSendConfig) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// LogValue redacts configuration diagnostics.
func (EmailSigninSendConfig) LogValue() slog.Value {
	return slog.StringValue("otphttp.EmailSigninSendConfig(redacted)")
}

// SendResponse exposes enumeration-safe original command status, not challenge,
// recipient or delivery state. Accepted means native issuance or suppression
// committed, never that a recipient exists or a message was delivered. Unknown
// remains unknown; retain the original key/input when resolving a native retry.
// No cookie, code, destination, device or session authority is returned.
type SendResponse struct {
	Accepted      bool               `json:"accepted"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome string             `json:"commitOutcome"`
	Error         string             `json:"error,omitempty"`
}

type sendAttempt struct {
	out       SendResponse
	attempted bool
}
type sendAttemptKey struct{}
type sendInput struct {
	facts   identityhttp.NetworkFacts
	request otp.SendRequest
	phone   phone.SigninSendRequest
	device  session.BrowserDevice
	attempt *sendAttempt
	locales []string
	captcha []byte
}

// SendState retains opaque request-local custody. It is not an authenticated
// user or reusable clearance. Copies may be observed by synchronous middleware;
// only detached safe attempted status is exposed. Do not retain beyond request.
type SendState struct{ input *sendInput }

// Attempt returns safe detached metadata; true means the native call was
// entered, not commitment or delivery. Zero has no attempted Send.
func (s SendState) Attempt() (SendResponse, bool) {
	if s.input == nil || s.input.attempt == nil {
		return SendResponse{CommitOutcome: "none"}, false
	}
	return s.input.attempt.out, s.input.attempt.attempted
}

// Format prevents traversal of private destination and credential custody.
func (SendState) Format(s fmt.State, _ rune) { io.WriteString(s, "otphttp.SendState(redacted)") }

// MarshalJSON denies implicit request-state export.
func (SendState) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText denies implicit request-state export.
func (SendState) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// LogValue redacts request-state diagnostics.
func (SendState) LogValue() slog.Value { return slog.StringValue("otphttp.SendState(redacted)") }

// NewEmailSigninSendHandler constructs only POST /v1/otp/send for selected email
// signin. Closed JSON requires flowID and email. Exactly one Idempotency-Key is
// required and mapped unchanged; query/trailers/Authorization and all body
// alternatives deny. Exact HTTPS mapped tenant/Origin, original flow and valid
// existing device custody are mandatory. No fallback creates a replacement.
// Email owns normalization; trusted IP and scoped device feed native admission.
// Shared rate.delivery precedes one Send, with no automatic retries. Responses
// are no-store/nosniff JSON: 202 accepted, 400 input, 403 origin or risk
// denial, 404 path, 405 method, 421 host, 429 rate, 409 conflict/in-progress,
// 503 unavailable. A 429 for the send family's resend interval or hourly
// limit or a risk throttle, and a 403 risk denial, are final for their
// Idempotency-Key; a later send needs a new key.
// Errors preserve safe original outcome without claiming rollback or delivery.
// This constructor selects no feature metadata or full OTP/reference journey.
func NewEmailSigninSendHandler(c EmailSigninSendConfig) (http.Handler, error) {
	return NewEmailSigninSendHandlerWithMiddleware(c, nil)
}

// NewEmailSigninSendHandlerWithMiddleware retains real typed phases. Decode
// acquires immutable input, Authenticate is public/no-user, Admit owns transport
// delivery budgets, Handle calls the native owner once. Hooks cannot replace
// source custody or emit credentials, including cookie/CSRF response trailers.
func NewEmailSigninSendHandlerWithMiddleware(c EmailSigninSendConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newSigninSendHandler(c, middleware, nil)
}

func newSigninSendHandler(c EmailSigninSendConfig, middleware []identityhttp.MiddlewareDescriptor, phoneProfile *phoneSigninSendProfile) (http.Handler, error) {
	return newSigninSendHandlerSelected(c, middleware, phoneProfile, nil)
}

func newSigninSendHandlerSelected(c EmailSigninSendConfig, middleware []identityhttp.MiddlewareDescriptor, phoneProfile *phoneSigninSendProfile, localization *sendLocalization) (http.Handler, error) {
	if phoneProfile == nil && nilOwner(c.Service) || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || !sendTarget(c.TargetID) {
		return nil, identityhttp.ErrInvalidInput
	}
	deliverySelection, _ := c.Service.(*sendDeliverySelection)
	resetSelection, passwordReset := c.Service.(*passwordResetSendSelection)
	if passwordReset && (resetSelection == nil || phoneProfile != nil || c.TargetID != "identity.otp.password-reset") {
		return nil, identityhttp.ErrInvalidInput
	}
	if c.Captcha != nil && (phoneProfile != nil || passwordReset || nilOwner(c.Captcha)) {
		return nil, identityhttp.ErrInvalidInput
	}
	replay := sendReplayProbe(c, phoneProfile, deliverySelection, resetSelection)
	action, operation, path, field := authorization.Action("identity.otp.send"), "identity.otp.send", "/v1/otp/send", "email"
	if phoneProfile != nil {
		action, operation, path, field = "identity.phone.signin", "identity.phone.send-signin", "/v1/phone/send-signin", "number"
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
	flowCookie, err := c.FlowCookie.DeletionAttributes()
	if err != nil || flowCookie.Name != "__Host-identity_flow" {
		return nil, identityhttp.ErrInvalidInput
	}
	devices, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	var addresses email.AddressParser
	if phoneProfile == nil {
		addresses, err = email.NewAddressParser(c.Address)
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	caller := func(tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Action: action, Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(operation)}}}
	}
	if caller("configuration").Validate() != nil || !validActorID(c.ActorID) {
		return nil, identityhttp.ErrInvalidInput
	}
	attemptFor := func(r *http.Request) *sendAttempt {
		if r != nil {
			if a, ok := r.Context().Value(sendAttemptKey{}).(*sendAttempt); ok {
				return a
			}
		}
		return &sendAttempt{out: SendResponse{CommitOutcome: "none"}}
	}
	respond := func(w http.ResponseWriter, r *http.Request, a *sendAttempt, status int, code string) {
		a.out.Error = code
		if localization != nil && code != "" && localization.writeError(w, r, a, status, code) {
			return
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(a.out)
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		a := attemptFor(r)
		a.out.Accepted = false
		failure := signinFailure{status: 503, code: "unavailable"}
		if errors.Is(err, identityhttp.ErrInvalidInput) {
			failure = signinFailure{status: 400, code: "invalid_request"}
		}
		var specific signinFailure
		if errors.As(err, &specific) {
			failure = specific
		}
		if failure.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if failure.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(failure.retry, time.Hour)+time.Second-1)/time.Second), 10))
		}
		respond(w, r, a, failure.status, failure.code)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[SendState]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (SendState, error) {
			s := SendState{input: &sendInput{attempt: attemptFor(r)}}
			if r.URL.Path != path || r.URL.EscapedPath() != r.URL.Path {
				return s, signinFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, signinFailure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			if passwordReset {
				for name := range r.Header {
					if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-CSRF-Token") {
						return s, identityhttp.ErrInvalidInput
					}
				}
			}
			key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, signinFailure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := origin.Check(r); err != nil {
				return s, signinFailure{status: 403, code: "origin_denied"}
			}
			bearer, found, err := decoder.CookieBearer(r, flowCookie.Name, identityhttp.HeaderRequired)
			if err != nil || !found {
				return s, identityhttp.ErrInvalidInput
			}
			deviceBearer, found, err := decoder.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
			if err != nil || !found {
				return s, identityhttp.ErrInvalidInput
			}
			device, err := devices.Resolve(r.Context(), c.Now(), facts.TenantID(), string(c.Origin), deviceBearer.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			input, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil {
				if r.Context().Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return s, identityhttp.ErrUnavailable
				}
				return s, identityhttp.ErrInvalidInput
			}
			var flowID, address, token string
			fields := map[string]any{"flowID": &flowID, field: &address}
			if c.Captcha != nil {
				fields["captchaToken"] = &token
			}
			if !recoveryFields(input, fields) || c.Captcha != nil && (len(token) == 0 || len(token) > 8192) {
				return s, identityhttp.ErrInvalidInput
			}
			if c.Captcha != nil {
				s.input.captcha = []byte(token)
			}
			id, err := identity.ParsePreAuthTransactionID(flowID)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			flow, err := otp.NewPreAuthSendFlow(id, bearer)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			var number phone.Number
			canonical := ""
			channel := otp.ChannelEmail
			if phoneProfile != nil {
				number, err = phoneProfile.policy.Canonicalize(r.Context(), address)
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				record, err := number.Record()
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				canonical, channel = record.E164, otp.ChannelSMS
			} else {
				parsed, err := addresses.Parse(email.AddressInput(address))
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				canonical = parsed.Canonical().Record().Value
			}
			destination, err := otp.NewDestinationInput(canonical)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.input.request = otp.SendRequest{TenantID: facts.TenantID(), Caller: caller(facts.TenantID()), Flow: flow, Channel: channel, Destination: destination, Purpose: otp.PurposeSignin, TargetID: c.TargetID, Network: facts.ClientIP().String(), Device: device.DeviceID(), IdempotencyKey: key}
			if passwordReset {
				s.input.request.Purpose = otp.PurposePasswordReset
			}
			if s.input.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if phoneProfile != nil {
				s.input.phone, err = phone.NewSigninSendRequest(phone.SigninSendRequestSpec{TenantID: facts.TenantID(), Number: number, Caller: s.input.request.Caller, Flow: flow, Network: s.input.request.Network, Device: device.DeviceID(), IdempotencyKey: key})
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			s.input.facts, s.input.device = facts, device
			if phoneProfile == nil && deliverySelection != nil {
				s.input.locales = deliverySelection.selectLocales(r.Header)
			}
			return s, nil
		},
		Authenticate: func(_ *http.Request, s SendState) (SendState, error) { return s, nil },
		Admit: func(r *http.Request, s SendState) error {
			// Every request pays the IP bucket before any owner lookup, so
			// replays stay throttled and an IP flood never reaches the probe.
			// An exact keyed replay of a committed send only returns its
			// immutable receipt, so it skips the destination bucket. A probe
			// error or any other answer pays that bucket as a new send does.
			// An IP refusal returns before the destination bucket, so its
			// Retry-After reflects the IP bucket alone.
			if err := signinRateError(c.Rate.AdmitDeliveryIP(r.Context(), s.input.facts, operation)); err != nil {
				return err
			}
			if replay != nil {
				if replayed, err := replay(r.Context(), s); err == nil && replayed {
					return nil
				}
			}
			return signinRateError(c.Rate.AdmitDeliveryIdentifier(r.Context(), s.input.facts, identityhttp.AuthRateRequest{OperationID: operation, Identifier: s.input.request.Destination.Value()}))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s SendState) {
			a := s.input.attempt
			if !c.Now().Before(s.input.device.ExpiresAt()) {
				reject(w, r, identityhttp.ErrInvalidInput)
				return
			}
			a.attempted = true
			a.out.CommitOutcome = "unknown"
			var result otp.SendResult
			var err error
			if phoneProfile != nil {
				result, err = phoneProfile.owner.SendSignin(r.Context(), s.input.phone)
			} else if c.Captcha != nil {
				defer clear(s.input.captcha)
				result, err = c.Captcha.SendWithLocalesAndCaptcha(r.Context(), s.input.request, s.input.locales, s.input.captcha)
			} else if deliverySelection != nil && len(s.input.locales) != 0 {
				result, err = deliverySelection.native.SendWithLocales(r.Context(), s.input.request, s.input.locales)
			} else {
				result, err = c.Service.Send(r.Context(), s.input.request)
			}
			if result.CommandID != "" {
				if _, e := identity.ParseCommandID(string(result.CommandID)); e != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				a.out.CommandID = result.CommandID
			}
			if result.Outcome != 0 {
				a.out.CommitOutcome = outcome(result.Outcome)
			}
			// Retain every native outcome, but use the router's credential-free
			// cancellation failure profile even for conflict/in-progress receipts.
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			// A hook rejection runs before any durable write. Its reasons are
			// operator data and never reach the client.
			if _, rejected := errors.AsType[identity.HookRejectedError](err); rejected && result.CommandID == "" {
				a.out.CommitOutcome = "not_committed"
				reject(w, r, signinFailure{status: 403, code: "rejected"})
				return
			}
			// The send family's resend interval or hourly limit refused it,
			// definitely: nothing was sent, and the client waits RetryAfter.
			if limited, ok := errors.AsType[otp.SendLimitedError](err); ok && limited.RetryAfter >= time.Second && limited.RetryAfter <= time.Hour {
				a.out.CommitOutcome = "not_committed"
				reject(w, r, signinFailure{status: 429, code: "rate_limited", retry: limited.RetryAfter})
				return
			}
			if result.Outcome == identity.CommitOutcomeConflict {
				reject(w, r, signinFailure{status: 409, code: "conflict"})
				return
			}
			if result.Outcome == identity.CommitOutcomeInProgress {
				reject(w, r, signinFailure{status: 409, code: "in_progress", retry: result.RetryAfter})
				return
			}
			if c.Captcha != nil && result.Outcome == identity.CommitOutcomeNotCommitted && c.Captcha.CaptchaRejected(err) {
				// The provider rejected the token before any send effect and
				// the key is usable again at once: retry it with a new token.
				// Every other refusal keeps its own outcome.
				reject(w, r, signinFailure{status: 403, code: "captcha_rejected"})
				return
			}
			if _, denied := errors.AsType[otp.SendDeniedError](err); denied && result.Outcome == identity.CommitOutcomeNotCommitted {
				// The risk policy denied it definitely, before any send effect,
				// and the refusal is final for its Idempotency-Key.
				a.out.CommitOutcome = "not_committed"
				reject(w, r, signinFailure{status: 403, code: "denied"})
				return
			}
			if err != nil || r.Context().Err() != nil || result.CommandID == "" || result.Outcome != identity.CommitOutcomeCommitted {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			a.out.Accepted = true
			respond(w, r, a, 202, "")
		},
	})
	if err != nil {
		return nil, err
	}
	return &sendPipeline{pipeline: pipeline}, nil
}

// KeyedSendReplayer is the optional read-only probe of a native Send owner. It
// reports true only when the request's idempotency key maps, under the same
// intent, to a committed send whose replay can never issue anything new, and
// it answers identically for registered and absent destinations. The handler
// charges the IP bucket first, then skips only the destination bucket for that
// exact replay; Send still replays and authenticates the original request
// itself. A record retired between the probe and Send makes that one request a
// new send without a destination debit; the IP bucket bounds that window.
type KeyedSendReplayer interface {
	KeyedSendReplay(context.Context, otp.SendRequest) (bool, error)
}

// KeyedPhoneSendReplayer is KeyedSendReplayer for a phone signin Send owner.
type KeyedPhoneSendReplayer interface {
	KeyedSendSigninReplay(context.Context, phone.SigninSendRequest) (bool, error)
}

// sendReplayProbe selects the probe of the same owner Handle calls. Owners
// without one keep every request charged.
func sendReplayProbe(c EmailSigninSendConfig, phoneProfile *phoneSigninSendProfile, delivery *sendDeliverySelection, reset *passwordResetSendSelection) func(context.Context, SendState) (bool, error) {
	if phoneProfile != nil {
		if probe, ok := phoneProfile.owner.(KeyedPhoneSendReplayer); ok {
			return func(ctx context.Context, s SendState) (bool, error) {
				return probe.KeyedSendSigninReplay(ctx, s.input.phone)
			}
		}
		return nil
	}
	var owner any = c.Service
	switch {
	case c.Captcha != nil:
		owner = c.Captcha
	case delivery != nil:
		owner = delivery.native
	case reset != nil:
		owner = reset.PasswordResetService
	}
	if probe, ok := owner.(KeyedSendReplayer); ok {
		return func(ctx context.Context, s SendState) (bool, error) {
			return probe.KeyedSendReplay(ctx, s.input.request)
		}
	}
	return nil
}

func sendTarget(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// Send borrows the existing credential-response guard in its permanently
// unissued state. Only the actual consuming signin pipeline can set that guard's
// private issuance tuple; Send never gains cookie/CSRF output ownership.
type sendPipeline struct{ pipeline http.Handler }

func (p *sendPipeline) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if p == nil || p.pipeline == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	bound, err := identityhttp.WithOperationMiddleware(p.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &sendPipeline{pipeline: bound}, nil
}
func (p *sendPipeline) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), sendAttemptKey{}, &sendAttempt{out: SendResponse{CommitOutcome: "none"}}))
	}
	(&signinPipeline{pipeline: p.pipeline}).ServeHTTP(w, r)
}
