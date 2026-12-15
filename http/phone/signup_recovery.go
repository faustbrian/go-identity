package phonehttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
)

const signupRecoveryMethod = "phone-signup"

type signupRecoveryState struct {
	facts   identityhttp.NetworkFacts
	request otp.SigninRecoveryRequest
	*signupVerifyAttempt
}

func (signupRecoveryState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "phonehttp.signupRecoveryState(redacted)")
}
func (signupRecoveryState) MarshalJSON() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}
func (signupRecoveryState) MarshalText() ([]byte, error) {
	return nil, phone.ErrVerificationDisclosure
}

// Historical recovery authenticates the original cookie in the native owner.
// A live-source lookup would incorrectly reject consumed or expired challenges.
func newSignupRecoveryHandler(c SignupVerificationConfig) (http.Handler, error) {
	if nilOwner(c.SignupVerify) || !c.VerificationRate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	decoder, err := newSignupVerifyDecoder(signupVerifyDecodeConfig{Network: c.Network, Origin: c.Origin, FlowCookie: c.FlowCookie, Device: c.Device, Now: c.Now})
	if err != nil {
		return nil, err
	}
	caller := func(tenant identity.TenantID) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
			Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)},
			Action: "identity.phone.verify", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.verify"},
		}}
	}
	if caller("configuration").Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[signupRecoveryState]{
		MaximumDuration: c.MaximumDuration,
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			denial := failure{503, "unavailable", 0}
			var malformed identityhttp.DecodeError
			var forbidden identity.ForbiddenError
			if errors.Is(err, identityhttp.ErrInvalidInput) || errors.As(err, &malformed) {
				denial = failure{400, "invalid_request", 0}
			} else if errors.As(err, &forbidden) {
				denial = failure{403, "denied", 0}
			}
			var specific failure
			if errors.As(err, &specific) {
				denial = specific
			}
			if denial.status == http.StatusMethodNotAllowed {
				w.Header().Set("Allow", http.MethodPost)
			}
			if denial.retry > 0 {
				retry := (min(max(denial.retry, time.Second), time.Hour) + time.Second - 1) / time.Second
				w.Header().Set("Retry-After", strconv.FormatInt(int64(retry), 10))
			}
			writeSignupVerifyResponse(w, signupVerifyAttemptFor(r), denial.status, denial.code)
		},
		Decode: func(r *http.Request) (s signupRecoveryState, err error) {
			s.signupVerifyAttempt = signupVerifyAttemptFor(r)
			if r.URL.Path != "/v1/phone/verify/recover" || r.URL.EscapedPath() != r.URL.Path {
				return s, failure{404, "not_found", 0}
			}
			if r.Method != http.MethodPost {
				return s, failure{405, "method_not_allowed", 0}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			// An ambient session cookie does not select or authorize this explicit
			// public branch. Credential/token headers are not alternative proofs.
			for name := range r.Header {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "X-CSRF-Token") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			if _, _, err := decoder.body.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = decoder.network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return s, failure{421, "misdirected_request", 0}
			}
			if s.facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := decoder.origin.Check(r); err != nil {
				return s, failure{403, "origin_denied", 0}
			}
			bearer, present, err := decoder.body.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			device, present, err := decoder.body.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := decoder.devices.Resolve(r.Context(), c.Now(), s.facts.TenantID(), string(c.Origin), device.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder.body, r)
			if err != nil {
				return s, err
			}
			var method, flowID string
			var recovery map[string]json.RawMessage
			if !closedFields(fields, map[string]any{"method": &method, "flowID": &flowID, "recovery": &recovery}) || method != signupRecoveryMethod {
				return s, identityhttp.ErrInvalidInput
			}
			id, err := identity.ParsePreAuthTransactionID(flowID)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			flow, err := otp.NewPreAuthSendFlow(id, bearer)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			original, err := decodeRecovery(recovery)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			binding, _ := original.Bindings()
			correlation, err := otp.NewSigninRecovery(otp.SigninRecoveryBindings(binding))
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.request = otp.SigninRecoveryRequest{TenantID: s.facts.TenantID(), Caller: caller(s.facts.TenantID()), Flow: flow, Recovery: correlation}
			if s.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s signupRecoveryState) (signupRecoveryState, error) {
			return s, rateError(c.VerificationRate.AdmitIP(r.Context(), s.facts))
		},
		Admit: func(*http.Request, signupRecoveryState) error { return nil },
		Handle: func(w http.ResponseWriter, r *http.Request, s signupRecoveryState) {
			original, _ := s.request.Recovery.Bindings()
			wire := recoveryWire(otp.CheckRecoveryBindings(original))
			s.out.CommandID, s.out.CommitOutcome, s.out.Recovery = original.Attempt.CommandID, "unknown", &wire
			result, nativeErr := c.SignupVerify.RecoverVerify(r.Context(), s.request)
			observed, err := result.Recovery.Bindings()
			if err != nil || observed != original || result.Issuance.CommandID != original.Attempt.CommandID || !result.Issuance.Replayed {
				writeSignupVerifyResponse(w, s.signupVerifyAttempt, 503, "unavailable")
				return
			}
			s.out.CommitOutcome = outcome(result.Issuance.CommitOutcome)
			// RecoverOTPFeatureCommand preserves a classified original denial as
			// NotCommitted plus ForbiddenError. Only that exact, credential-free
			// historical tuple is resolved here; current denials without a matching
			// receipt and errors carrying another failure remain unavailable.
			_, originalDenied := nativeErr.(identity.ForbiddenError)
			retainedDenial := originalDenied && result.Issuance.CommitOutcome == identity.CommitOutcomeNotCommitted &&
				result.SessionID == "" && result.Issuance.Token == (session.Token{}) &&
				result.CSRFToken == (session.CSRFToken{}) && result.Issuance.Cookie.Value == ""
			nativeFailure := nativeErr != nil && !retainedDenial
			if nativeFailure || r.Context().Err() != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted && result.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted {
				writeSignupVerifyResponse(w, s.signupVerifyAttempt, 503, "unavailable")
				return
			}
			if result.Issuance.CommitOutcome == identity.CommitOutcomeCommitted {
				if !signupRecoverySessionID(result.SessionID) {
					writeSignupVerifyResponse(w, s.signupVerifyAttempt, 503, "unavailable")
					return
				}
				s.out.SessionID = result.SessionID
			} else if result.SessionID != "" {
				writeSignupVerifyResponse(w, s.signupVerifyAttempt, 503, "unavailable")
				return
			}
			writeSignupVerifyResponse(w, s.signupVerifyAttempt, 200, "")
		},
	})
	if err != nil {
		return nil, err
	}
	// This response guard never releases credentials unless a fresh Verify
	// explicitly records both credential headers. Recovery records neither.
	return &signupVerifyHandler{pipeline: pipeline}, nil
}

func signupRecoverySessionID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < 33 || id[i] > 126 {
			return false
		}
	}
	return true
}
