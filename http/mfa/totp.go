// Package mfahttp provides opt-in standard-library transport for owned MFA
// workflows. Transport admission never substitutes for native factor policy.
package mfahttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// TOTPVerifyService borrows the same native completion and authenticated
// original-source owner. Source returns immutable issued subject/child/lifetime,
// never JSON-selected identity or permission to complete. Both calls are bounded
// and concurrent-safe; the owner outlives handler calls.
type TOTPVerifyService interface {
	TotpVerify(context.Context, mfa.TotpVerifyRequest) (mfa.TotpVerifyResult, error)
	TotpVerificationRateSource(context.Context, mfa.TotpVerifyRequest) (identity.UserID, string, time.Duration, error)
}

// TOTPVerifyConfig configures one native TOTP browser-completion owner, selected
// by its FeatureConfig field. Verification-origin completion requires the
// explicit verification selector and never acts as a default or fallback.
// Network, origin, callback, actor/revision, audience, device and session
// cookie match native issuance. Rate and Service are borrowed concurrent-safe
// owners. Now is prompt and concurrent-safe; MaximumDuration is1ms..30s, with
// earlier inbound deadlines winning. Construction performs no IO or issuance.
type TOTPVerifyConfig struct {
	// PasswordPrimary explicitly selects password-origin delivery. False retains
	// email-possession delivery; the selected native owner still authenticates
	// its exact magic-link or registration-verification origin without fallback.
	PasswordPrimary bool
	// PasskeyPrimary selects original UV-passkey plus independent TOTP session
	// provenance. It is mutually exclusive with PasswordPrimary and does not
	// enable enrollment, recovery codes or another primary's fallback.
	PasskeyPrimary bool
	// PhoneOTPPrimary selects an original phone SMS-code primary plus TOTP:
	// the issued session must retain phone OTP provenance. It is exclusive
	// with the other primaries and permits no trusted device, recovery or OTP.
	PhoneOTPPrimary bool
	// OAuthPrimary selects an original identity/oauth signin primary plus
	// TOTP: the issued session must retain OAuth MFA primary provenance. It is
	// exclusive with the other primaries and permits no trusted device,
	// recovery or OTP.
	OAuthPrimary bool
	// TrustedDevice permits the existing trustDevice input only for explicitly
	// selected password-primary TOTP completion. False denies that input; true
	// still requires fresh committed native custody and never enables its use.
	TrustedDevice   bool
	Network         identityhttp.NetworkConfig
	Service         TOTPVerifyService
	Rate            *identityhttp.ChallengeVerificationRateLimiter
	Origin          identityhttp.Origin
	CallbackURL     string
	SessionCookie   session.CookiePolicy
	Device          session.BrowserDeviceConfig
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	Audience        string
	Now             func() time.Time
	MaximumDuration time.Duration

	// LogoutCSRFCookie, when set, also delivers the new session's CSRF
	// synchronizer as this readable cookie with a fresh committed completion,
	// as password sign-in does when the OIDC issuer's RP-initiated logout is
	// selected: its confirmation page reads the synchronizer from this cookie.
	// Its name must differ from every other cookie the completion sets. Nil
	// delivers none; retries, ambiguity and failures never deliver it.
	LogoutCSRFCookie *session.CSRFCookiePolicy

	// securityKey is set only by NewSecurityKeyAssertVerifyHandler; it is
	// never selected through exported configuration.
	securityKey SecurityKeyVerifyService
}

// TOTPVerifyResponse is no-store outcome metadata. SignedIn means this response
// delivered new committed credentials; a historical commit is not new delivery.
// JSON never contains a code, proof, token, synchronizer or subject.
type TOTPVerifyResponse struct {
	RecoveryRequired *bool              `json:"recoveryRequired,omitempty"`
	SignedIn         bool               `json:"signedIn"`
	CommitOutcome    string             `json:"commitOutcome"`
	CommandID        identity.CommandID `json:"commandID,omitempty"`
	SessionID        string             `json:"sessionID,omitempty"`
	Error            string             `json:"error,omitempty"`
}

type rejection struct {
	status int
	code   string
	retry  time.Duration
}

func (r rejection) Error() string { return "mfahttp: request rejected" }

type attemptKey struct{}
type attempt struct {
	out                         TOTPVerifyResponse
	proof                       capability.Proof
	ctx                         context.Context
	cookie, csrf, trustedCookie string
	csrfCookie                  string
	trustedDelivery             func() (string, error)
	fresh                       func() bool
	// clearHandoff clears the OAuth MFA handoff cookie on every answer to a
	// request whose bearer it carried.
	clearHandoff bool
}
type input struct {
	request  mfa.TotpVerifyRequest
	recovery mfa.RecoveryUseRequest
	otp      mfa.OtpVerifyRequest
	key      mfa.SecurityKeyAssertVerifyRequest
	facts    identityhttp.NetworkFacts
	rate     identityhttp.ChallengeVerificationRateRequest
	wire     string
}

type completionResult struct {
	Outcome          identity.CommitOutcome
	Session          session.IssueResult
	CSRFToken        session.CSRFToken
	TrustedDevice    mfa.TrustedDeviceCredential
	recoveryRequired bool
}

func current(r *http.Request) *attempt { return r.Context().Value(attemptKey{}).(*attempt) }

// NewTOTPVerifyHandler selects POST /v1/mfa/totp-verify only. Original command,
// flow, child/factor IDs, proof, opaque code, callback and trust-device choice are
// closed JSON. Idempotency-Key, Authorization, query and redirects are forbidden.
// Native unsupported trusted-device requests deny, not silently degrade.
func NewTOTPVerifyHandler(c TOTPVerifyConfig) (http.Handler, error) {
	return NewTOTPVerifyHandlerWithMiddleware(c, nil)
}

// NewTOTPVerifyHandlerWithMiddleware binds actual decode, IP/source, challenge
// admission and native execution phases. Hooks cannot replace private input or
// credential output; final response commitment rechecks delivery freshness.
func NewTOTPVerifyHandlerWithMiddleware(c TOTPVerifyConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newCompletionHandler(c, nil, middleware)
}

func newCompletionHandler(c TOTPVerifyConfig, recoveryService RecoveryUseService, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newNativeCompletionHandler(c, recoveryService, nil, middleware)
}

func newNativeCompletionHandler(c TOTPVerifyConfig, recoveryService RecoveryUseService, otpService OTPVerifyService, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	recovery := recoveryService != nil
	otp := otpService != nil
	// The security-key variant is selected only by its own constructor.
	keyService := c.securityKey
	key := keyService != nil
	if c.PasskeyPrimary && (c.PasswordPrimary || recovery || otp) || c.PhoneOTPPrimary && (c.PasswordPrimary || c.PasskeyPrimary || c.TrustedDevice || recovery || otp) {
		return nil, identityhttp.ErrInvalidInput
	}
	if c.OAuthPrimary && (c.PasswordPrimary || c.PasskeyPrimary || c.PhoneOTPPrimary || c.TrustedDevice || key) {
		return nil, identityhttp.ErrInvalidInput
	}
	if c.TrustedDevice && (!c.PasswordPrimary || c.PasskeyPrimary || recovery || otp) {
		return nil, identityhttp.ErrInvalidInput
	}
	var service any = c.Service
	operation, path := "identity.mfa.totp-verify", "/v1/mfa/totp-verify"
	if recovery {
		service = recoveryService
		operation, path = "identity.mfa.recovery-use", "/v1/mfa/recovery-use"
	}
	// Secondary OTP completes a password or, under its own singleton
	// X-MFA-Variant: oauth arm, an OAuth signin primary; so does a recovery
	// code beside its original magic-link or password primary.
	oauthVariant := (otp || recovery) && c.OAuthPrimary
	if otp {
		if recovery || c.PasswordPrimary == c.OAuthPrimary {
			return nil, identityhttp.ErrInvalidInput
		}
		service = otpService
		operation, path = "identity.mfa.otp-verify", "/v1/mfa/otp-verify"
	}
	if key {
		if recovery || otp || !c.PasswordPrimary || c.TrustedDevice {
			return nil, identityhttp.ErrInvalidInput
		}
		service = keyService
		operation, path = "identity.mfa.security-key-assert-verify", "/v1/mfa/security-key-assert-verify"
	}
	if service == nil || reflect.ValueOf(service).Kind() == reflect.Pointer && reflect.ValueOf(service).IsNil() || !c.Rate.Configured() || c.Now == nil || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || len(c.Audience) == 0 || len(c.Audience) > 256 {
		return nil, identityhttp.ErrInvalidInput
	}
	u, err := url.Parse(c.CallbackURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.Contains(c.CallbackURL, "#") || len(c.CallbackURL) > 2048 {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil || cookie.Name == "__Host-identity_flow" || cookie.Name == "__Host-identity_device" || cookie.Name == "__Host-identity_trusted_device" {
		return nil, identityhttp.ErrInvalidInput
	}
	if c.LogoutCSRFCookie != nil {
		synchronizer, err := c.LogoutCSRFCookie.DeletionAttributes()
		if err != nil || synchronizer.Name == cookie.Name || synchronizer.Name == "__Host-identity_flow" || synchronizer.Name == "__Host-identity_device" || synchronizer.Name == "__Host-identity_trusted_device" {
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
	devices, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	caller := func(tenant identity.TenantID, child string) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Action: authorization.Action(operation), Resource: authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(child)}}}
	}
	if caller("configuration", "configuration").Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		a := current(r)
		a.cookie, a.csrf, a.trustedCookie, a.csrfCookie = "", "", "", ""
		a.trustedDelivery = nil
		a.out.SignedIn = false
		a.out.RecoveryRequired = nil
		a.out.SessionID = ""
		f := rejection{status: 503, code: "unavailable"}
		var specific rejection
		var denied identity.ForbiddenError
		var conflict identity.ConflictError
		var invalid identity.InvalidInputError
		var unknown identity.UnknownCommitError
		var busy identity.InProgressError
		switch {
		case errors.As(err, &specific):
			f = specific
		case errors.As(err, &unknown):
			// The outcome is not known yet: repeat the same command; never
			// an outage, which 503 means.
			a.out.CommitOutcome = "unknown"
			f = rejection{status: 202, code: "unknown"}
		case errors.As(err, &busy):
			a.out.CommitOutcome = "in_progress"
			f = rejection{status: 202, code: "in_progress", retry: busy.RetryAfter}
		case errors.Is(err, identityhttp.ErrInvalidInput) || errors.As(err, &invalid):
			f = rejection{status: 400, code: "invalid_request"}
		case errors.As(err, &denied):
			f = rejection{status: 403, code: "denied"}
		case errors.As(err, &conflict):
			f = rejection{status: 409, code: "conflict"}
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		a.out.Error = f.code
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(a.out)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[input]{MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: reject,
		Decode: func(r *http.Request) (input, error) {
			var s input
			if r.URL.Path != path || r.URL.EscapedPath() != r.URL.Path {
				return s, rejection{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, rejection{status: 405, code: "method_not_allowed"}
			}
			// Only the OAuth arm reads the handoff cookie a redirect or
			// form-post OAuth signin set, and every answer it gives to such a
			// request clears it, refusals included. Every other arm ignores
			// and keeps it. The request still passes every check the body
			// path does: exact Origin, the original flow and device cookies.
			var fromCookie bool
			var handoffWire string
			if c.OAuthPrimary {
				if handoff, err := r.Cookie(oauthMFAHandoffCookie); err == nil && handoff != nil {
					fromCookie, handoffWire = true, handoff.Value
					current(r).clearHandoff = true
				}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			variant := false
			for name, values := range r.Header {
				if oauthVariant && strings.EqualFold(name, "X-MFA-Variant") {
					// The OAuth OTP arm owns exactly the singleton "oauth" value.
					if variant || len(values) != 1 || values[0] != "oauth" {
						return s, identityhttp.ErrInvalidInput
					}
					variant = true
					continue
				}
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "X-CSRF-Token") || (otp || key) && strings.EqualFold(name, "X-MFA-Variant") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			if oauthVariant && !variant {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, rejection{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, rejection{status: 403, code: "https_required"}
			}
			if _, err = origin.Check(r); err != nil {
				return s, rejection{status: 403, code: "origin_denied"}
			}
			browser, present, err := decoder.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			deviceCookie, present, err := decoder.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			device, err := devices.Resolve(r.Context(), c.Now(), facts.TenantID(), facts.Origin(), deviceCookie.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			fields := 8
			if recovery {
				fields = 6
			} else if otp || key {
				fields = 7
			}
			// An OAuth primary's redirect or form-post callback handed the
			// bearer over in the handoff cookie instead of the body: the body
			// then omits token, and both at once are refused.
			if _, ok := body["token"]; ok && fromCookie {
				return s, identityhttp.ErrInvalidInput
			}
			if fromCookie {
				fields--
			}
			if err != nil || len(body) != fields {
				return s, identityhttp.ErrInvalidInput
			}
			defer func() {
				for _, raw := range body {
					clear(raw)
				}
			}()
			var command, flow, child, factor, wire, code, callback string
			members := map[string]*string{"commandID": &command, "preAuthID": &flow, "challengeID": &child, "factorID": &factor, "token": &wire, "code": &code, "callbackURL": &callback}
			if recovery {
				members = map[string]*string{"commandID": &command, "preAuthID": &flow, "continuationID": &child, "token": &wire, "recoveryCode": &code, "callbackURL": &callback}
			} else if otp {
				members = map[string]*string{"commandID": &command, "preAuthID": &flow, "continuationID": &child, "token": &wire, "code": &code, "callbackURL": &callback}
			} else if key {
				// code carries the ceremony ID; the assertion is the credential object.
				members = map[string]*string{"commandID": &command, "preAuthID": &flow, "continuationID": &child, "token": &wire, "ceremonyID": &code, "callbackURL": &callback}
			}
			if fromCookie {
				delete(members, "token")
				wire = handoffWire
			}
			for name, dst := range members {
				raw, ok := body[name]
				if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			var trust bool
			var assertion []byte
			if key {
				raw, ok := body["credential"]
				if !ok || len(raw) < 2 || raw[0] != '{' {
					return s, identityhttp.ErrInvalidInput
				}
				assertion = append([]byte(nil), raw...)
			} else if !recovery {
				raw, ok := body["trustDevice"]
				if !ok || string(raw) == "null" || json.Unmarshal(raw, &trust) != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			if trust && !c.TrustedDevice {
				return s, rejection{status: http.StatusForbidden, code: "denied"}
			}
			if callback != c.CallbackURL {
				return s, identityhttp.ErrInvalidInput
			}
			id, err := identity.ParseCommandID(command)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			preauth, err := identity.ParsePreAuthTransactionID(flow)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := identity.ParseCommandID(child); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := identity.ParseCommandID(factor); !recovery && !otp && !key && err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if len(wire) < 32 || len(wire) > 4096 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, s.wire = facts, wire
			if key {
				s.key = mfa.SecurityKeyAssertVerifyRequest{TenantID: facts.TenantID(), CommandID: id, PreAuthID: preauth, ContinuationID: mfa.ContinuationID(child), CeremonyID: code, ExpectedVersion: 1, Response: assertion, Cookie: browser, Origin: string(c.Origin), Callback: callback, Network: facts.ClientIP().String(), Device: device.DeviceID(), Caller: caller(facts.TenantID(), child)}
			} else if recovery {
				opaque, err := auth.NewRecoveryCode(code)
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				s.recovery = mfa.RecoveryUseRequest{TenantID: facts.TenantID(), CommandID: id, PreAuthID: preauth, ContinuationID: mfa.ContinuationID(child), RecoveryCode: opaque, Cookie: browser, Origin: string(c.Origin), Callback: callback, Network: facts.ClientIP().String(), Device: device.DeviceID(), Caller: caller(facts.TenantID(), child)}
			} else {
				opaque, err := auth.NewOneTimeCode(code)
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				if otp {
					s.otp = mfa.OtpVerifyRequest{TenantID: facts.TenantID(), CommandID: id, PreAuthID: preauth, ContinuationID: mfa.ContinuationID(child), Code: opaque, TrustDevice: trust, Cookie: browser, Origin: string(c.Origin), Callback: callback, Network: facts.ClientIP().String(), Device: device.DeviceID(), Caller: caller(facts.TenantID(), child)}
				} else {
					s.request = mfa.TotpVerifyRequest{TenantID: facts.TenantID(), CommandID: id, PreAuthID: preauth, ChallengeID: mfa.ChallengeID(child), FactorID: mfa.FactorID(factor), Code: opaque, TrustDevice: trust, Cookie: browser, Origin: string(c.Origin), Callback: callback, Network: facts.ClientIP().String(), Device: device.DeviceID(), Caller: caller(facts.TenantID(), child)}
				}
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s input) (input, error) {
			if err := rateError(c.Rate.AdmitIP(r.Context(), s.facts)); err != nil {
				return s, err
			}
			proof, err := capability.ParseProof(s.wire, capability.DefaultLimits())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			current(r).proof = proof
			s.wire = ""
			var user identity.UserID
			var child string
			var lifetime time.Duration
			if key {
				s.key.Proof = proof
				if s.key.Validate() != nil {
					return s, identityhttp.ErrInvalidInput
				}
				user, child, lifetime, err = keyService.SecurityKeyVerificationRateSource(r.Context(), s.key)
			} else if recovery && recoveryService != nil {
				s.recovery.Proof = proof
				if s.recovery.Validate() != nil {
					return s, identityhttp.ErrInvalidInput
				}
				user, child, lifetime, err = recoveryService.RecoveryVerificationRateSource(r.Context(), s.recovery)
			} else if otp && otpService != nil {
				s.otp.Proof = proof
				if s.otp.Validate() != nil {
					return s, identityhttp.ErrInvalidInput
				}
				user, child, lifetime, err = otpService.OtpVerificationRateSource(r.Context(), s.otp)
			} else {
				s.request.Proof = proof
				if s.request.Validate() != nil {
					return s, identityhttp.ErrInvalidInput
				}
				user, child, lifetime, err = c.Service.TotpVerificationRateSource(r.Context(), s.request)
			}
			if err != nil {
				return s, err
			}
			if r.Context().Err() != nil {
				return s, identityhttp.ErrUnavailable
			}
			s.rate = identityhttp.ChallengeVerificationRateRequest{OperationID: operation, UserID: user, ChallengeID: child, ChallengeLifetime: lifetime}
			return s, nil
		},
		Admit: func(r *http.Request, s input) error {
			return rateError(c.Rate.AdmitChallenge(r.Context(), s.facts, s.rate))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s input) {
			a := current(r)
			a.ctx = r.Context()
			commandID := s.request.CommandID
			if recovery {
				commandID = s.recovery.CommandID
			} else if otp {
				commandID = s.otp.CommandID
			} else if key {
				commandID = s.key.CommandID
			}
			a.out.CommandID = commandID
			a.out.CommitOutcome = "unknown"
			var result completionResult
			var err error
			if recovery && recoveryService != nil {
				completed, completionErr := recoveryService.RecoveryUse(r.Context(), s.recovery)
				result = completionResult{Outcome: completed.Outcome, Session: completed.Session, CSRFToken: completed.CSRFToken, recoveryRequired: completed.RecoveryRequired}
				err = completionErr
			} else if key {
				completed, completionErr := keyService.AssertVerify(r.Context(), s.key)
				result = completionResult{Outcome: completed.Outcome, Session: completed.Session, CSRFToken: completed.CSRFToken}
				err = completionErr
			} else if otp && otpService != nil {
				completed, completionErr := otpService.OtpVerify(r.Context(), s.otp)
				result = completionResult{Outcome: completed.Outcome, Session: completed.Session, CSRFToken: completed.CSRFToken}
				err = completionErr
			} else {
				completed, completionErr := c.Service.TotpVerify(r.Context(), s.request)
				result = completionResult{Outcome: completed.Outcome, Session: completed.Session, CSRFToken: completed.CSRFToken, TrustedDevice: completed.TrustedDevice}
				err = completionErr
			}
			if result.Session.CommandID == commandID && result.Outcome == result.Session.CommitOutcome {
				a.out.CommitOutcome = outcome(result.Outcome)
			}
			if err != nil {
				// An owner that reports an unknown or still-running outcome
				// beside a non-definite error has not refused: the outcome is
				// still to be learned by repeating the same command.
				if result.Session.CommandID == commandID && result.Outcome == result.Session.CommitOutcome && !definiteCompletionRefusal(err) && !errors.As(err, new(identity.UnknownCommitError)) && !errors.As(err, new(identity.InProgressError)) {
					switch result.Outcome {
					case identity.CommitOutcomeUnknown:
						err = identity.UnknownCommitError{CommandID: commandID}
					case identity.CommitOutcomeInProgress:
						err = identity.InProgressError{CommandID: commandID, RetryAfter: result.Session.RetryAfter}
					}
				}
				reject(w, r, err)
				return
			}
			if r.Context().Err() != nil || result.Session.CommandID != commandID || result.Outcome != result.Session.CommitOutcome {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if result.Outcome != identity.CommitOutcomeCommitted {
				status, code := 503, "unavailable"
				switch result.Outcome {
				case identity.CommitOutcomeConflict:
					status, code = 409, "conflict"
				case identity.CommitOutcomeInProgress:
					status, code = 202, "in_progress"
				case identity.CommitOutcomeUnknown:
					status, code = 202, "unknown"
				case identity.CommitOutcomeNotCommitted:
					status, code = 403, "denied"
				case identity.CommitOutcomeInvalid, identity.CommitOutcomeCommitted:
					// An invalid outcome stays an outage; committed never
					// reaches this branch.
				}
				reject(w, r, rejection{status: status, code: code, retry: result.Session.RetryAfter})
				return
			}
			if result.Session.Replayed {
				reject(w, r, rejection{status: 409, code: "replay"})
				return
			}
			cookie, csrfCookie, csrf, id, fresh, err := deliverCompletion(c, s, result)
			if err != nil {
				reject(w, r, err)
				return
			}
			trustedDelivery, err := prepareTrustedDeviceDelivery(c, s, result.TrustedDevice)
			if err != nil {
				reject(w, r, err)
				return
			}
			a.cookie, a.csrfCookie, a.csrf, a.fresh = cookie, csrfCookie, csrf, fresh
			a.trustedDelivery = trustedDelivery
			a.out.SignedIn = true
			if recovery {
				a.out.RecoveryRequired = &result.recoveryRequired
			}
			a.out.SessionID = id
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(a.out)
		},
	})
	if err != nil {
		return nil, err
	}
	return &responsePipeline{pipeline: pipeline}, nil
}

func rateError(result identityhttp.AuthRateResult, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return rejection{status: 429, code: "rate_limited", retry: result.RetryAfter}
	}
	if err != nil || !result.Allowed {
		return identityhttp.ErrUnavailable
	}
	return nil
}

// definiteCompletionRefusal reports whether a completion error is a
// definite answer (a specific rejection, invalid input, a denial or a
// conflict) rather than a failure to learn the outcome.
func definiteCompletionRefusal(err error) bool {
	var specific rejection
	return errors.As(err, &specific) || errors.Is(err, identityhttp.ErrInvalidInput) || errors.As(err, new(identity.InvalidInputError)) ||
		errors.As(err, new(identity.ForbiddenError)) || errors.As(err, new(identity.ConflictError))
}

func outcome(o identity.CommitOutcome) string {
	switch o {
	case identity.CommitOutcomeCommitted:
		return "committed"
	case identity.CommitOutcomeNotCommitted:
		return "not_committed"
	case identity.CommitOutcomeConflict:
		return "conflict"
	case identity.CommitOutcomeInProgress:
		return "in_progress"
	}
	return "unknown"
}

// Format redacts credential, owner and configuration state.
func (TOTPVerifyConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfahttp.TOTPVerifyConfig(redacted)"))
}

// MarshalJSON denies implicit configuration/credential export.
func (TOTPVerifyConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit export and map-key disclosure.
func (TOTPVerifyConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
