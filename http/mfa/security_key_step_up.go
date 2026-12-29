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
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// securityKeyStepUpCeremonyLifetime is the WebAuthn ceremony's fixed
// lifetime, the window the verify quota counts attempts over.
const securityKeyStepUpCeremonyLifetime = 5 * time.Minute

// SecurityKeyStepUpConfig selects authenticated security-key proof issuance
// for organization owner actions. Borrowed session, service and rate owners
// must be bounded and safe for concurrent use. Cookie, exact origins,
// revision and Now are trusted startup policy. MaximumDuration is 1ms..30s.
type SecurityKeyStepUpConfig struct {
	// Purposes selects exact organization owner actions (archive, restore,
	// delete and owner transfer), identity.mfa.factor-update and
	// identity.mfa.disable. A body purpose outside it is refused. An owner
	// action names its organization in organizationID; factor management
	// and disable name the one factor the proof may change in factorID.
	Purposes        []auth.Purpose
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Service         mfa.SecurityKeyStepUpService
	OptionsRate     *identityhttp.AuthRateLimiter
	VerifyRate      *identityhttp.ChallengeVerificationRateLimiter
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format redacts borrowed runtime custody and deployment policy.
func (SecurityKeyStepUpConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "mfahttp.SecurityKeyStepUpConfig(redacted)")
}

// MarshalJSON rejects implicit configuration export.
func (SecurityKeyStepUpConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit configuration export.
func (SecurityKeyStepUpConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue returns only a fixed redacted marker.
func (SecurityKeyStepUpConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.SecurityKeyStepUpConfig(redacted)")
}

// NewSecurityKeyStepUpOptionsHandler owns the singleton X-MFA-Variant:
// step-up arm of POST /v1/mfa/security-key-assert-options without
// registering it. Closed JSON accepts a selected purpose with organizationID,
// or identity.mfa.factor-update or identity.mfa.disable with factorID;
// the Idempotency-Key header, the original cookie, Origin and CSRF are
// required. Options go only to the invocation that freshly committed the
// command; a same-key replay answers its metadata.
func NewSecurityKeyStepUpOptionsHandler(c SecurityKeyStepUpConfig) (http.Handler, error) {
	return newSecurityKeyStepUpHandler(c, false, nil)
}

// NewSecurityKeyStepUpVerifyHandler owns the singleton X-MFA-Variant:
// step-up arm of POST /v1/mfa/security-key-assert-verify without
// registering it. Closed JSON accepts commandID, optionsCommandID, the
// assertion response, purpose and organizationID or factorID, which must be
// the ones the options bound. Only a fresh known commit returns the proofID.
func NewSecurityKeyStepUpVerifyHandler(c SecurityKeyStepUpConfig) (http.Handler, error) {
	return newSecurityKeyStepUpHandler(c, true, nil)
}

// securityKeyStepUpPurpose is the closed set of actions a security-key
// step-up may prove.
func securityKeyStepUpPurpose(p auth.Purpose) bool {
	switch p {
	case "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer", mfa.SecurityKeyFactorUpdatePurpose, mfa.SecurityKeyDisablePurpose:
		return true
	default:
		return false
	}
}

// securityKeyFactorPurpose reports a purpose that binds one factor rather
// than an organization: factor management and disable.
func securityKeyFactorPurpose(p auth.Purpose) bool {
	return p == mfa.SecurityKeyFactorUpdatePurpose || p == mfa.SecurityKeyDisablePurpose
}

type securityKeyStepUpState struct {
	facts        identityhttp.NetworkFacts
	bearer       bearerauth.BearerCredential
	credential   session.Credential
	csrf         session.CSRFToken
	origin       identityhttp.Origin
	key          identity.IdempotencyKey
	command      identity.CommandID
	options      identity.CommandID
	purpose      auth.Purpose
	organization string
	factor       mfa.FactorID
	response     []byte
	read         session.GetResult
	user         identity.UserID
	optionsReq   mfa.SecurityKeyStepUpOptionsRequest
	verifyReq    mfa.SecurityKeyStepUpVerifyRequest
}

func newSecurityKeyStepUpHandler(c SecurityKeyStepUpConfig, verify bool, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if !c.Sessions.Configured() || enableNil(c.Service) || c.Now == nil || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		!verify && !c.OptionsRate.Configured() || verify && !c.VerifyRate.Configured() || len(c.Purposes) == 0 || len(c.Purposes) > 6 {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Purposes = slices.Clone(c.Purposes)
	for i, purpose := range c.Purposes {
		if !securityKeyStepUpPurpose(purpose) || slices.Contains(c.Purposes[:i], purpose) {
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
	path, operation, flag := "/v1/mfa/security-key-assert-options", "identity.mfa.security-key-step-up-options", "accepted"
	fields := []string{"purpose"}
	if verify {
		path, operation, flag = "/v1/mfa/security-key-assert-verify", "identity.mfa.security-key-step-up-verify", "verified"
		fields = []string{"commandID", "optionsCommandID", "response", "purpose"}
	}
	writeFailure := func(w http.ResponseWriter, f enableFailure, observation map[string]any) {
		if observation == nil {
			observation = map[string]any{"commitOutcome": "none"}
		}
		observation[flag] = false
		observation["error"] = f.code
		if f.status == http.StatusMethodNotAllowed {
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
			return enableFailure{status: http.StatusBadRequest, code: "invalid_request"}
		case errors.As(err, new(identity.ProofDeniedError)), errors.As(err, new(identity.ForbiddenError)):
			return enableFailure{status: http.StatusForbidden, code: "denied"}
		case errors.As(err, new(identity.ConflictError)):
			return enableFailure{status: http.StatusConflict, code: "conflict"}
		}
		return enableFailure{status: http.StatusServiceUnavailable, code: "unavailable"}
	}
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
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[securityKeyStepUpState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (securityKeyStepUpState, error) {
			s := securityKeyStepUpState{}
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
				return s, enableFailure{status: http.StatusNotFound, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, enableFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, enableFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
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
				return s, enableFailure{status: http.StatusForbidden, code: "origin_or_csrf_denied"}
			}
			s.origin, err = origins.Check(r)
			if err != nil {
				return s, enableFailure{status: http.StatusForbidden, code: "origin_or_csrf_denied"}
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
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			// The purpose selects the one record field: factor management
			// and disable name a factor, an owner action an organization.
			var purpose string
			if raw, ok := body["purpose"]; !ok || len(raw) < 2 || raw[0] != '"' || json.Unmarshal(raw, &purpose) != nil {
				return s, identityhttp.ErrInvalidInput
			}
			record := "organizationID"
			if securityKeyFactorPurpose(auth.Purpose(purpose)) {
				record = "factorID"
			}
			names := append(slices.Clone(fields), record)
			if len(body) != len(names) {
				return s, identityhttp.ErrInvalidInput
			}
			text := map[string]string{}
			for _, name := range names {
				raw, ok := body[name]
				if !ok {
					return s, identityhttp.ErrInvalidInput
				}
				if name == "response" {
					// The browser's assertion is a JSON object, retained as
					// sent for the native verifier.
					if len(raw) < 2 || raw[0] != '{' || len(raw) > 128<<10 || !json.Valid(raw) {
						return s, identityhttp.ErrInvalidInput
					}
					s.response = slices.Clone(raw)
					continue
				}
				var value string
				if len(raw) < 2 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
					return s, identityhttp.ErrInvalidInput
				}
				text[name] = value
			}
			s.purpose = auth.Purpose(text["purpose"])
			if !slices.Contains(c.Purposes, s.purpose) {
				return s, identityhttp.ErrInvalidInput
			}
			if record == "factorID" {
				factor, err := identity.ParseCommandID(text["factorID"])
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				s.factor = mfa.FactorID(factor)
			} else if s.organization = text["organizationID"]; !securityKeyStepUpOrganization(s.organization) {
				return s, identityhttp.ErrInvalidInput
			}
			if !verify {
				return s, nil
			}
			if s.command, err = identity.ParseCommandID(text["commandID"]); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if s.options, err = identity.ParseCommandID(text["optionsCommandID"]); err != nil || s.options == s.command {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s securityKeyStepUpState) (securityKeyStepUpState, error) {
			if verify {
				out, err := c.VerifyRate.AdmitIP(r.Context(), s.facts)
				if errors.Is(err, identityhttp.ErrRateLimited) {
					return s, enableFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: out.RetryAfter}
				}
				if err != nil || !out.Allowed {
					return s, identityhttp.ErrUnavailable
				}
			}
			read, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !read.Authenticated {
				return s, enableFailure{status: http.StatusUnauthorized, code: "denied"}
			}
			b, err := read.Session.Bindings()
			if err != nil || b.TenantID != s.facts.TenantID() || read.ValidateAt(c.Now()) != nil {
				return s, identityhttp.ErrUnavailable
			}
			s.read, s.user = read, b.UserID
			if !verify {
				// The authenticated arm's own buckets, never the login arm's
				// pre-auth continuation budget.
				if err := rateError(c.OptionsRate.AdmitSecurityKeyStepUpOptions(r.Context(), s.facts, string(b.UserID))); err != nil {
					return s, err
				}
			}
			caller := authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)}, Action: authorization.Action(operation), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
			if !verify {
				s.optionsReq = mfa.SecurityKeyStepUpOptionsRequest{TenantID: b.TenantID, IdempotencyKey: s.key, Session: s.bearer, CSRFToken: s.csrf, Purpose: s.purpose, OrganizationID: s.organization, FactorID: s.factor, Caller: caller, Origin: string(s.origin), Network: s.facts.ClientIP().String()}
				if s.optionsReq.Validate() != nil {
					return s, identityhttp.ErrInvalidInput
				}
				return s, nil
			}
			s.verifyReq = mfa.SecurityKeyStepUpVerifyRequest{TenantID: b.TenantID, CommandID: s.command, OptionsCommandID: s.options, Response: s.response, Session: s.bearer, CSRFToken: s.csrf, Purpose: s.purpose, OrganizationID: s.organization, FactorID: s.factor, Caller: caller, Origin: string(s.origin), Network: s.facts.ClientIP().String()}
			if s.verifyReq.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Admit: func(r *http.Request, s securityKeyStepUpState) error {
			if !verify {
				if s.read.ValidateAt(c.Now()) != nil {
					return identityhttp.ErrUnavailable
				}
				return nil
			}
			// Quota counts attempts against the options ceremony over its
			// fixed lifetime, never a body-selected or renewed window.
			// The route's catalog operation owns the verification quota.
			out, err := c.VerifyRate.AdmitChallenge(r.Context(), s.facts, identityhttp.ChallengeVerificationRateRequest{OperationID: securityKeyAssertVerifyOperation, UserID: s.user, ChallengeID: string(s.options), ChallengeLifetime: securityKeyStepUpCeremonyLifetime})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return enableFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || s.read.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s securityKeyStepUpState) {
			defer clear(s.response)
			if s.read.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if !verify {
				result, err := c.Service.StepUpOptions(r.Context(), s.optionsReq)
				if pending(w, result.Outcome, err, result.CommandID) {
					return
				}
				observation := enableObservation(mfa.EnableResult{CommandID: result.CommandID, Outcome: result.Outcome})
				if err != nil || r.Context().Err() != nil {
					writeFailure(w, classify(err), observation)
					return
				}
				securityKeyStepUpOptionsCommitted(w, r, c, s, result, observation, writeFailure)
				return
			}
			result, err := c.Service.StepUpVerify(r.Context(), s.verifyReq)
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
				writeFailure(w, enableFailure{status: http.StatusConflict, code: "replay"}, observation)
				return
			}
			b, bindingErr := s.read.Session.Bindings()
			if result.Outcome != identity.CommitOutcomeCommitted || bindingErr != nil || proof.Proof.ID != auth.ProofID(s.command) || proof.Proof.Tenant != string(s.facts.TenantID()) || proof.Proof.Subject != string(s.user) || proof.Proof.Method != "security-key" || proof.Proof.Assurance != auth.AssuranceMultiFactor || proof.Proof.Purpose != s.purpose || proof.Action != string(s.purpose) || proof.SessionID != b.SessionID || proof.SessionVersion != b.Version || s.read.ValidateAt(c.Now()) != nil || c.Now().Add(identity.MaximumStampLead).Before(proof.Proof.IssuedAt) || !c.Now().Before(proof.Proof.ExpiresAt) {
				writeFailure(w, enableFailure{status: http.StatusServiceUnavailable, code: "unavailable"}, observation)
				return
			}
			data, err := json.Marshal(map[string]any{"verified": true, "commitOutcome": "committed", "commandID": s.command, "proofID": proof.Proof.ID})
			if err != nil {
				writeFailure(w, enableFailure{status: http.StatusServiceUnavailable, code: "unavailable"}, observation)
				return
			}
			defer clear(data)
			start := c.Now()
			writeSecretJSON(w, r, data, observation, func() bool {
				at := c.Now()
				return !at.Before(start) && at.Before(proof.Proof.ExpiresAt) && s.read.ValidateAt(at) == nil
			})
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

// securityKeyStepUpOptionsCommitted delivers fresh options for a ceremony
// bound to this command, the caller and the request origin, or the terminal
// options_unavailable answer. A replay answers metadata only.
func securityKeyStepUpOptionsCommitted(w http.ResponseWriter, r *http.Request, c SecurityKeyStepUpConfig, s securityKeyStepUpState, result mfa.SecurityKeyStepUpOptionsResult, out map[string]any, writeFailure func(http.ResponseWriter, enableFailure, map[string]any)) {
	unavailable := func() {
		delete(out, "options")
		writeFailure(w, securityKeyOptionsUnavailable, out)
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		writeFailure(w, enableFailure{status: http.StatusServiceUnavailable, code: "unavailable"}, out)
		return
	}
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
		unavailable()
		return
	}
	out["accepted"], out["commitOutcome"], out["commandID"], out["replayed"] = true, "committed", result.CommandID, result.Replayed
	ceremony, has := result.Options.Ceremony()
	if result.Replayed {
		if has {
			unavailable()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	intent := ceremony.Intent
	if !has || ceremony.ID != string(result.CommandID) || ceremony.ExpiresAt.IsZero() || !ceremony.ExpiresAt.Equal(result.ExpiresAt) || intent.Kind != "get" || intent.Context.CommandID != result.CommandID ||
		intent.Context.TenantID != s.facts.TenantID() || intent.Context.UserID != s.user || len(intent.AllowedCredentials) != 1 || intent.Origin != string(s.origin) {
		unavailable()
		return
	}
	out["expiresAt"] = ceremony.ExpiresAt.UTC()
	fresh := func() bool {
		now := c.Now()
		return now.Before(ceremony.ExpiresAt) && s.read.ValidateAt(now) == nil && r.Context().Err() == nil
	}
	var options []byte
	defer func() { clear(options) }()
	if !fresh() || result.Options.TransferJSON(r.Context(), func(_ context.Context, wire []byte) error {
		if len(wire) == 0 || len(wire) > 262144 || !json.Valid(wire) {
			return identityhttp.ErrUnavailable
		}
		options = slices.Clone(wire)
		return nil
	}) != nil {
		unavailable()
		return
	}
	out["options"] = json.RawMessage(options)
	data, err := json.Marshal(out)
	if err != nil || !fresh() {
		clear(data)
		unavailable()
		return
	}
	defer clear(data)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}

// securityKeyStepUpOrganization bounds the organization a step-up names: 1
// to 128 visible ASCII bytes, as the mfa request contract requires.
func securityKeyStepUpOrganization(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}
