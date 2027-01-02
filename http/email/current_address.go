package emailhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// CurrentAddressChangeService is the selected keyed change owner that requires
// old-address confirmation before any candidate is attached. Request sends a
// challenge to the verified primary only; Confirm consumes that challenge with
// a separate fresh action proof and queues new-address possession. Promotion
// remains the existing change-confirm operation. Both stages correlate the
// exact Idempotency-Key with one original command: a matching retry observes
// that command, never spent proof again; changed intent conflicts. Owners
// authenticate original custody, CSRF, tenant and current authority, return
// zero metadata on error, honor cancellation and support concurrent calls.
type CurrentAddressChangeService interface {
	CurrentAddressChangeRequest(context.Context, CurrentAddressChangeRequest) (CurrentAddressChangeResult, error)
	CurrentAddressChangeConfirm(context.Context, CurrentAddressChangeConfirmation) (CurrentAddressChangeResult, error)
}

// CurrentAddressChangeRequest is the initiating old-address challenge input.
// Tenant, caller and network are trusted composition, not browser authority.
type CurrentAddressChangeRequest struct {
	TenantID       identity.TenantID
	NewAddress     email.AddressInput
	Callback       url.URL
	IdempotencyKey identity.IdempotencyKey
	Primary        email.RequestPrimary
	Caller         authorization.DecisionContext
	Network        string
}

// CurrentAddressChangeConfirmation continues one original request. CandidateID
// is the value the original request returned; Token is the delivered
// old-address proof. Neither selects the mailbox or callback.
type CurrentAddressChangeConfirmation struct {
	TenantID       identity.TenantID
	CandidateID    identity.IdentifierID
	Token          capability.Proof
	IdempotencyKey identity.IdempotencyKey
	Primary        email.RequestPrimary
	Caller         authorization.DecisionContext
	Network        string
}

// CurrentAddressChangeResult is credential-free original stage metadata.
// CandidateID is present only for a committed request stage. Committed never
// means sent, verified, attached by the request stage, or primary-changed.
type CurrentAddressChangeResult struct {
	CommandID   identity.CommandID
	Outcome     identity.CommitOutcome
	CandidateID identity.IdentifierID
	RetryAfter  time.Duration
}

// validCurrentAddressReceipt applies the owner receipt rules that
// email.VerificationSendResult.Validate applies to the other request
// operations: a known outcome, a parseable command that a commit carries, a
// bounded retry only while in progress, and a candidate for a committed
// request stage.
func validCurrentAddressReceipt(r CurrentAddressChangeResult, confirm bool) bool {
	switch r.Outcome {
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
	case identity.CommitOutcomeInvalid:
		return false
	default:
		return false
	}
	if r.CommandID != "" {
		if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
			return false
		}
	}
	if r.Outcome == identity.CommitOutcomeCommitted && r.CommandID == "" {
		return false
	}
	if r.RetryAfter < 0 || r.RetryAfter > time.Minute || r.Outcome != identity.CommitOutcomeInProgress && r.RetryAfter != 0 {
		return false
	}
	if r.Outcome == identity.CommitOutcomeCommitted && !confirm {
		if _, err := identity.ParseIdentifierID(string(r.CandidateID)); err != nil {
			return false
		}
	}
	return true
}

// CurrentAddressRequestConfig selects the cookie-authenticated keyed
// old-address-confirmed change profile at POST /v1/email/change-request. It is
// an alternative to FeatureConfig.ChangeRequest, which notifies the old address
// only. Network, origin and positive policy revision are trusted startup input.
// Proofs reads the original action-bound password proof. SecretRate applies
// canonical keyed secret admission before every native stage. MaximumDuration
// is 1ms..30s. Owners are borrowed; construction performs no IO.
type CurrentAddressRequestConfig struct {
	Network         identityhttp.NetworkConfig
	Proofs          auth.ReauthenticationSource
	Service         CurrentAddressChangeService
	SecretRate      *identityhttp.KeyedSecretRateLimiter
	Cookie          session.CookiePolicy
	Origin          identityhttp.Origin
	PolicyRevision  authorization.Revision
	MaximumDuration time.Duration
}

type currentAddressState struct {
	facts     identityhttp.NetworkFacts
	primary   email.RequestPrimary
	proofID   auth.ProofID
	confirm   bool
	address   email.AddressInput
	callback  url.URL
	candidate identity.IdentifierID
	token     string
	proof     capability.Proof
	key       identity.IdempotencyKey
	caller    authorization.DecisionContext
	user      identity.UserID
}

const currentAddressAction = "identity.email.change-request"

// NewCurrentAddressChangeRequestHandler selects POST /v1/email/change-request
// for the old-address-confirmed profile. A body of proofID/newAddress/callback
// starts the change and returns proofRequired=current_address with the
// candidateID. A body of proofID/token/candidateID continues it and returns
// proofRequired=new_address. Exactly one cookie, Origin, X-CSRF-Token and
// Idempotency-Key are required; bearer, query, trailers and unknown or mixed
// fields deny. No session, cookie, redirect or automatic signin is returned.
func NewCurrentAddressChangeRequestHandler(c CurrentAddressRequestConfig) (http.Handler, error) {
	return newCurrentAddressHandler(c, nil)
}

func newCurrentAddressHandler(c CurrentAddressRequestConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if nilService(c.Proofs) || nilService(c.Service) || !c.SecretRate.Configured() || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	asRequest := func(s currentAddressState) CurrentAddressChangeRequest {
		return CurrentAddressChangeRequest{TenantID: s.facts.TenantID(), NewAddress: s.address, Callback: s.callback, IdempotencyKey: s.key, Primary: s.primary, Caller: s.caller, Network: s.facts.ClientIP().String()}
	}
	asConfirmation := func(s currentAddressState) CurrentAddressChangeConfirmation {
		return CurrentAddressChangeConfirmation{TenantID: s.facts.TenantID(), CandidateID: s.candidate, Token: s.proof, IdempotencyKey: s.key, Primary: s.primary, Caller: s.caller, Network: s.facts.ClientIP().String()}
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		out := requestAttempt(r)
		out.Queued, out.DeliveryState, out.ProofRequired, out.CandidateID = false, "", "", ""
		f := failure{503, "unavailable", 0}
		if errors.Is(err, identityhttp.ErrInvalidInput) || errors.Is(err, email.ErrInvalidVerification) {
			f = failure{400, "invalid_request", 0}
		}
		var specific failure
		if errors.As(err, &specific) {
			f = specific
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(f.retry, time.Hour)+time.Second-1)/time.Second), 10))
		}
		out.Error = f.code
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(out)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[currentAddressState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (s currentAddressState, err error) {
			if r.URL.Path != "/v1/email/change-request" || r.URL.EscapedPath() != r.URL.Path {
				return s, failure{404, "not_found", 0}
			}
			if r.Method != http.MethodPost {
				return s, failure{405, "method_not_allowed", 0}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, failure{421, "misdirected_request", 0}
			}
			if facts.Scheme() != "https" {
				return s, failure{403, "https_required", 0}
			}
			s.facts = facts
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			token, err := decoder.RequiredCookieBearer(r, cookie.Name)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := session.ParseToken(token.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.primary.Session = token
			key, err := decoder.RequiredIdempotencyKey(r)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.key = key
			s.primary.CSRFToken, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, failure{403, "origin_or_csrf_denied", 0}
			}
			fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			_, s.confirm = fields["token"]
			allowed := map[string]bool{"proofID": true, "newAddress": !s.confirm, "callback": !s.confirm, "token": s.confirm, "candidateID": s.confirm}
			for name := range fields {
				if !allowed[name] {
					return s, identityhttp.ErrInvalidInput
				}
			}
			var id string
			if !readString(fields, "proofID", &id) {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := identity.ParseCommandID(id); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.proofID = auth.ProofID(id)
			if s.confirm {
				var candidate string
				if !readString(fields, "token", &s.token) || len(s.token) > 4096 || !readString(fields, "candidateID", &candidate) {
					return s, identityhttp.ErrInvalidInput
				}
				s.candidate, err = identity.ParseIdentifierID(candidate)
				if err != nil {
					return s, identityhttp.ErrInvalidInput
				}
				return s, nil
			}
			var address, callback string
			if !readString(fields, "newAddress", &address) || len(address) > 4096 || !readString(fields, "callback", &callback) || len(callback) > 2048 {
				return s, identityhttp.ErrInvalidInput
			}
			parsed, err := url.Parse(callback)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.address, s.callback = email.AddressInput(address), *parsed
			return s, nil
		},
		Authenticate: func(r *http.Request, s currentAddressState) (currentAddressState, error) {
			record, err := c.Proofs.Reauthentication(r.Context(), s.proofID)
			if r.Context().Err() != nil || err != nil && !errors.Is(err, auth.ErrInvalidProof) {
				return s, identityhttp.ErrUnavailable
			}
			if err != nil || record.Proof.Proof.ID != s.proofID || record.Proof.Proof.Tenant != string(s.facts.TenantID()) || len(record.Proof.Proof.Subject) == 0 || len(record.Proof.Proof.Subject) > 128 {
				return s, failure{403, "denied", 0}
			}
			s.primary.Proof = record.Proof
			s.user = identity.UserID(record.Proof.Proof.Subject)
			s.caller = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(s.facts.TenantID()), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(s.user)}, Action: currentAddressAction, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(s.user)}}}
			if !s.confirm {
				// The notify profile's structural validation is shared; the
				// selected owner independently fixes old-address confirmation.
				structural := email.ChangeRequestRequest{TenantID: s.facts.TenantID(), NewAddress: s.address, CurrentAddressProofPolicy: email.NotifyCurrentAddress, Callback: s.callback, IdempotencyKey: s.key, Primary: s.primary, Caller: s.caller, Network: s.facts.ClientIP().String()}
				if structural.Validate() != nil {
					return s, identityhttp.ErrInvalidInput
				}
				return s, nil
			}
			limits := capability.DefaultLimits()
			limits.MaxTokenBytes = 4096
			s.proof, err = capability.ParseProof(s.token, limits)
			s.token = ""
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Admit: func(r *http.Request, s currentAddressState) error {
			out, err := c.SecretRate.Admit(r.Context(), s.facts, identityhttp.KeyedSecretRateRequest{OperationID: currentAddressAction, UserID: s.user, IdempotencyKey: s.key})
			return rateFailure(out, err)
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s currentAddressState) {
			out := requestAttempt(r)
			out.CommitOutcome = "unknown"
			var result CurrentAddressChangeResult
			var err error
			if s.confirm {
				result, err = c.Service.CurrentAddressChangeConfirm(r.Context(), asConfirmation(s))
			} else {
				result, err = c.Service.CurrentAddressChangeRequest(r.Context(), asRequest(s))
			}
			// Only a well-formed receipt is tied to this request: a malformed
			// one reports neither its claimed outcome nor its command.
			valid := validCurrentAddressReceipt(result, s.confirm)
			if valid {
				out.CommandID = result.CommandID
				out.CommitOutcome = outcome(result.Outcome)
			}
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if !valid && result.Outcome != identity.CommitOutcomeInvalid {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if result.Outcome == identity.CommitOutcomeInProgress {
				reject(w, r, failure{409, "in_progress", result.RetryAfter})
				return
			}
			if result.Outcome == identity.CommitOutcomeConflict {
				reject(w, r, failure{409, "conflict", 0})
				return
			}
			if err != nil {
				reject(w, r, requestOwnerFailure(err))
				return
			}
			if result.Outcome != identity.CommitOutcomeCommitted || out.CommandID == "" {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			out.Queued, out.DeliveryState, out.ProofRequired = true, "queued", "new_address"
			if !s.confirm {
				if _, e := identity.ParseIdentifierID(string(result.CandidateID)); e != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				out.ProofRequired, out.CandidateID = "current_address", result.CandidateID
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(out)
		},
	})
	if err != nil {
		return nil, err
	}
	return &confirmationPipeline{pipeline: &emailRequestPipeline{pipeline: pipeline}}, nil
}

// Format redacts borrowed proof, session and rate configuration.
func (CurrentAddressRequestConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("emailhttp.CurrentAddressRequestConfig(redacted)"))
}

// MarshalJSON refuses implicit configuration export.
func (CurrentAddressRequestConfig) MarshalJSON() ([]byte, error) {
	return nil, email.ErrSensitiveSerialization
}

// MarshalText refuses implicit text export.
func (CurrentAddressRequestConfig) MarshalText() ([]byte, error) {
	return nil, email.ErrSensitiveSerialization
}

// LogValue returns a constant redacted marker.
func (CurrentAddressRequestConfig) LogValue() slog.Value {
	return slog.StringValue("emailhttp.CurrentAddressRequestConfig(redacted)")
}

// Format redacts mailbox intent and original correlation.
func (CurrentAddressChangeRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("emailhttp.CurrentAddressChangeRequest(redacted)"))
}

// MarshalJSON refuses implicit sensitive request export.
func (CurrentAddressChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, email.ErrSensitiveSerialization
}

// LogValue returns a constant redacted marker.
func (CurrentAddressChangeRequest) LogValue() slog.Value {
	return slog.StringValue("emailhttp.CurrentAddressChangeRequest(redacted)")
}

// Format redacts the old-address proof and original correlation.
func (CurrentAddressChangeConfirmation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("emailhttp.CurrentAddressChangeConfirmation(redacted)"))
}

// MarshalJSON refuses implicit sensitive request export.
func (CurrentAddressChangeConfirmation) MarshalJSON() ([]byte, error) {
	return nil, email.ErrSensitiveSerialization
}

// LogValue returns a constant redacted marker.
func (CurrentAddressChangeConfirmation) LogValue() slog.Value {
	return slog.StringValue("emailhttp.CurrentAddressChangeConfirmation(redacted)")
}

func (currentAddressState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("emailhttp.currentAddressState(redacted)"))
}
func (currentAddressState) MarshalJSON() ([]byte, error) {
	return nil, email.ErrSensitiveSerialization
}
func (currentAddressState) LogValue() slog.Value {
	return slog.StringValue("emailhttp.currentAddressState(redacted)")
}
