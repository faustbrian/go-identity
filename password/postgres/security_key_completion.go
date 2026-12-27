package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyCompletionConfig selects native security-key completion of
// password-MFA continuations: assertion verification, the original
// continuation and session issuance in one transaction. Signin is the
// password owner's native configuration; Protocol is the assertion owner's
// relying party and challenge configuration it verifies against.
// ConfigurationID pins the immutable session and callback semantics; change
// it when they change. ActiveEnvelopeKeyID seals the retained session
// preparation with the constructor's envelope keys. RiskKeys protect the
// retained risk admission. Signin's transport selects cookie or bearer-only
// session issuance. Continuations must share Signin's session storage,
// identifier profile and admission policy. Construction performs no IO or
// callbacks.
type SecurityKeyCompletionConfig struct {
	ConfigurationID          string
	PolicyID                 string
	ActiveEnvelopeKeyID      string
	RiskKeys                 []risk.EvidenceKey
	MaximumDuration          time.Duration
	Signin                   SigninConfig
	Protocol                 webauthn.Config
	SecurityKeyPolicyID      string
	SecurityKeyPolicyVersion uint64
	Evaluation               risk.Evaluator
	Continuations            *SecurityKeyContinuations
}

// Format redacts deployment secrets and correlated configuration.
func (SecurityKeyCompletionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.SecurityKeyCompletionConfig(redacted)"))
}

// MarshalJSON denies implicit secret-bearing configuration export.
func (SecurityKeyCompletionConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyCompletionConfig) LogValue() slog.Value {
	return slog.StringValue("passwordpostgres.SecurityKeyCompletionConfig(redacted)")
}

// SecurityKeyCompletionService completes a password-MFA continuation
// with a verified security-key assertion. It owns no pool, transaction, cache
// or goroutine. Only a fresh known commit reveals session and CSRF tokens.
type SecurityKeyCompletionService struct {
	state *passwordSecurityKeyCompletionState
}

type passwordSecurityKeyCompletionState struct {
	pool        *database.Pool
	config      SecurityKeyCompletionConfig
	native      SigninConfig
	lanes       *SecurityKeyContinuations
	factors     *mfapg.SecurityKeyFactorReader
	store       *webauthnpg.Store
	protocol    webauthn.Config
	crypto      *envelope.Service
	custody     risk.ProtectedProviderAdmissionCustody
	evaluation  risk.Evaluator
	identity    [32]byte
	allowedRPID string
	// bearer selects bearer-only session issuance for a bearer sign-in.
	bearer bool
}

func invalidSecurityKeyCompletion() error {
	return identity.InvalidInputError{Field: "password_security_key_completion"}
}

func securityKeyCompletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-assert-verify", SchemaID: "mfa-security-key-assert-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// NewSecurityKeyCompletionService validates the selected completion and
// builds it without IO. Invalid or partial configuration is refused.
func NewSecurityKeyCompletionService(pool *database.Pool, n SecurityKeyCompletionConfig, keys *keyring.Provider) (*SecurityKeyCompletionService, error) {
	invalid := identity.InvalidInputError{Field: "password_security_key_completion"}
	lanes := n.Continuations
	if keys == nil || pool == nil || lanes == nil {
		return nil, invalid
	}
	p, protocol, evaluator := n.Signin, n.Protocol, n.Evaluation
	var bearer bool
	switch p.Transport {
	case password.CookieSignin:
	case password.BearerSignin:
		bearer = true
	default:
		return nil, invalid
	}
	if lanes.session != p.Session || lanes.profile != p.Profile || lanes.admission == nil || lanes.admission != p.Coordinator.AdmissionPolicy {
		return nil, invalid
	}
	if n.MaximumDuration < time.Millisecond || n.MaximumDuration > 5*time.Second || p.Coordinator.AdmissionPolicy == nil || p.Issuance.MaximumDuration <= 0 || p.Issuance.MaximumDuration > n.MaximumDuration {
		return nil, invalid
	}
	if _, err := identity.ParseIdentifierID(n.ConfigurationID); err != nil || n.PolicyID == "" || n.ActiveEnvelopeKeyID == "" {
		return nil, invalid
	}
	factors, err := mfapg.NewSecurityKeyFactorReader(pool, n.MaximumDuration)
	if err != nil {
		return nil, invalid
	}
	store, err := webauthnpg.New(pool, webauthnpg.Config{Coordinator: p.Coordinator, PolicyID: n.SecurityKeyPolicyID, PolicyVersion: n.SecurityKeyPolicyVersion})
	if err != nil {
		return nil, invalid
	}
	if _, err := newSecurityKeyCompletionIssuer(&securityKeyCompletionDelivery{}, p, bearer); err != nil {
		return nil, invalid
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	custody, err := risk.NewProtectedProviderAdmissionCustody(risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: n.ConfigurationID, Keys: n.RiskKeys})
	if err != nil {
		return nil, invalid
	}
	// The protocol owner's configuration must stay valid for verification.
	if _, err := webauthn.New(protocol, webauthn.Dependencies{Store: store}); err != nil {
		return nil, invalid
	}
	state := &passwordSecurityKeyCompletionState{pool: pool, config: n, native: p, lanes: lanes, factors: factors, store: store, protocol: protocol, crypto: crypto, custody: custody, evaluation: evaluator, allowedRPID: protocol.RelyingParty.ID, bearer: bearer}
	// This HMAC label derives the completion identity that keys retained
	// preparations; changing it would orphan preparations already stored.
	mac := hmac.New(sha256.New, []byte("reference-security-key-completion-v1"))
	_, _ = mac.Write([]byte(n.ConfigurationID + "\x00" + n.PolicyID + "\x00" + protocol.RelyingParty.ID))
	copy(state.identity[:], mac.Sum(nil))
	return &SecurityKeyCompletionService{state: state}, nil
}

// AssertVerify authenticates the original continuation and browser, verifies
// the assertion against the account's one confirmed key, then atomically
// consumes the ceremony and child, completes the continuation and persists
// the session. Failure, unknown outcomes and replay withhold credentials.
func (s *SecurityKeyCompletionService) AssertVerify(ctx context.Context, r mfa.SecurityKeyAssertVerifyRequest) (out mfa.SecurityKeyAssertVerifyResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidSecurityKeyCompletion()
	}
	state := s.state
	if !slices.Contains(state.protocol.RelyingParty.Origins, r.Origin) || r.TenantID != state.protocol.TenantID || r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = mfa.SecurityKeyAssertVerifyResult{}, identity.UnavailableError{}
		}
		if ctx.Err() != nil && out.Outcome != identity.CommitOutcomeUnknown {
			err = ctx.Err()
		}
		if err != nil {
			clearSecurityKeyCompletionDelivery(&out)
		}
	}()
	p := &securityKeyCompletionPhase{state: state, request: r, observedUntil: time.Now().UTC().Add(20 * time.Second)}
	if err = p.compose(); err != nil {
		return out, err
	}
	// A retry of a known command returns its metadata only.
	q := p.query()
	if observed, observeErr := p.coordinator.ObserveCommandAdmission(ctx, q, p.observer()); observeErr != nil || !observed.Absent {
		if observeErr != nil {
			return out, observeErr
		}
		receipt, recoverErr := p.coordinator.RecoverFeatureCommand(ctx, q, p.observer())
		return securityKeyCompletionReceipt(r.CommandID, receipt), recoverErr
	}
	if p.lane, err = state.lanes.selectLane(ctx, r.TenantID, r.PreAuthID); err != nil {
		return out, err
	}
	p.continuation, err = p.lane.source.authenticate(ctx, passwordSecurityKeyContinuationInput{TenantID: r.TenantID, ContinuationID: r.ContinuationID, Proof: r.Proof, PreAuthID: r.PreAuthID, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Callback: r.Callback})
	if err != nil {
		return out, err
	}
	b := p.continuation.bindings
	p.factor, err = state.factors.ReadAssertion(ctx, b.Grant, b.Issuer)
	if err != nil {
		return out, err
	}
	if p.factor.TenantID != r.TenantID || p.factor.UserID != b.UserID || p.factor.ContinuationID != r.ContinuationID || p.factor.RPID != state.allowedRPID || string(r.Caller.Request.Subject.ID) == string(b.UserID) {
		return out, identity.ForbiddenError{}
	}
	if err = p.prepareChild(ctx); err != nil {
		return out, err
	}
	protocol, err := webauthn.New(state.protocol, webauthn.Dependencies{Store: &securityKeyCompletionStore{Store: state.store, phase: p}})
	if err != nil {
		return out, identity.UnavailableError{}
	}
	_, verifyErr := protocol.VerifyAssertion(ctx, webauthn.VerifyAssertionRequest{
		Context:         webauthn.CeremonyContext{CommandID: r.CommandID, TenantID: r.TenantID, UserID: b.UserID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), CorrelationID: string(r.CommandID)},
		CeremonyID:      r.CeremonyID,
		Origin:          r.Origin,
		Response:        r.Response,
		ExpectedVersion: r.ExpectedVersion, ExpectedCredentialVersion: p.factor.CredentialVersion,
	})
	if p.ran {
		out = securityKeyCompletionReceipt(r.CommandID, p.result)
		if p.runErr != nil {
			return out, p.runErr
		}
	}
	if verifyErr != nil {
		return out, securityKeyCompletionProtocolError(r.CommandID, verifyErr)
	}
	if !p.ran || p.result.Outcome != identity.CommitOutcomeCommitted || !p.applied || p.prepared == (session.PreparedIssuance{}) {
		return out, identity.UnknownCommitError{CommandID: r.CommandID}
	}
	record, ok := p.prepared.Session()
	if !ok {
		return out, identity.UnavailableError{}
	}
	p.delivery.command, p.delivery.record, p.delivery.receipt, p.delivery.deliverable = p.command, record, p.result, true
	bound, err := p.issuer.BindMFASecurityKey(p.prepared, p.command)
	if err != nil {
		return out, err
	}
	out.Session, err = p.issuer.Issue(ctx, bound)
	out.Outcome = out.Session.CommitOutcome
	// Bearer sessions carry no CSRF state to deliver.
	if err == nil && out.Session.Token != (session.Token{}) && !p.state.bearer {
		out.CSRFToken, err = bound.CSRFToken()
	}
	return out, err
}

// newSecurityKeyCompletionIssuer builds the selected issuance: bearer-only
// with no CSRF key, or cookie sessions with CSRF.
func newSecurityKeyCompletionIssuer(delivery session.IssueExecutor, p SigninConfig, bearer bool) (*session.SessionIssuer, error) {
	if bearer {
		if p.CSRFKey != (session.CSRFKey{}) {
			return nil, invalidSecurityKeyCompletion()
		}
		return session.NewMFAPasswordBearerSessionIssuer(delivery, p.Issuance)
	}
	return session.NewMFAPasswordSessionIssuerWithCSRF(delivery, p.Issuance, p.CSRFKey)
}

// RecoverAssertVerify reconciles only the exact original command under the
// current query policy, without assertion, proof, cookie or credential.
func (s *SecurityKeyCompletionService) RecoverAssertVerify(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.SecurityKeyAssertVerifyResult, err error) {
	if ctx == nil || s == nil || s.state == nil || q.OperationID != securityKeyCompletionOperation().OperationID || q.UserID != "" || q.RecordID != "" || caller.Validate() != nil {
		return out, invalidSecurityKeyCompletion()
	}
	if _, err := identity.ParsePreAuthTransactionID(q.AnonymousFlowID); err != nil {
		return out, invalidSecurityKeyCompletion()
	}
	ctx, stop := context.WithTimeout(ctx, s.state.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = mfa.SecurityKeyAssertVerifyResult{}, identity.UnavailableError{}
		}
		clearSecurityKeyCompletionDelivery(&out)
	}()
	p := &securityKeyCompletionPhase{state: s.state}
	if err = p.compose(); err != nil {
		return out, err
	}
	caller = caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(q.AnonymousFlowID)}
	receipt, err := p.coordinator.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Feature != nil && receipt.Feature.Operation != securityKeyCompletionOperation() {
		return out, identity.UnavailableError{}
	}
	return securityKeyCompletionReceipt(q.CommandID, receipt), err
}

func securityKeyCompletionReceipt(id identity.CommandID, r identity.CommandResult) mfa.SecurityKeyAssertVerifyResult {
	return mfa.SecurityKeyAssertVerifyResult{Outcome: r.Outcome, Session: session.IssueResult{CommandID: id, CommitOutcome: r.Outcome, Replayed: r.Outcome == identity.CommitOutcomeCommitted, RetryAfter: r.RetryAfter}}
}

func clearSecurityKeyCompletionDelivery(r *mfa.SecurityKeyAssertVerifyResult) {
	r.Session.Token = session.Token{}
	r.Session.Cookie = http.Cookie{}
	r.CSRFToken = session.CSRFToken{}
}

// securityKeyCompletionProtocolError keeps the protocol owner's refusal
// class: a rejected assertion is forbidden, an ambiguous commit unknown.
func securityKeyCompletionProtocolError(id identity.CommandID, err error) error {
	var unknown webauthn.UnknownCommit
	var invalid webauthn.Invalid
	var conflict webauthn.Conflict
	switch {
	case errors.As(err, &unknown):
		return identity.UnknownCommitError{CommandID: id}
	case errors.As(err, &invalid):
		return identity.InvalidInputError{Field: "mfa_security_key_assert_verify"}
	case errors.As(err, &conflict):
		return identity.ConflictError{}
	case errors.As(err, new(webauthn.Denied)), errors.As(err, new(webauthn.Replay)):
		return identity.ForbiddenError{}
	}
	return identity.UnavailableError{}
}

// securityKeyCompletionStore runs assertion finalization through this
// invocation's phase; every other protocol operation is the native store's.
type securityKeyCompletionStore struct {
	*webauthnpg.Store
	phase *securityKeyCompletionPhase
}

func (s *securityKeyCompletionStore) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	return s.phase.finalize(ctx, input)
}

var (
	_ mfa.SecurityKeyCompletionService     = (*SecurityKeyCompletionService)(nil)
	_ kernel.FeaturePreparationContributor = (*securityKeyCompletionPhase)(nil)
)

// SecurityKeyVerificationRateSource authenticates the continuation's
// issuance and returns its subject, child and signed lifetime for HTTP
// quotas. A known command needs only the issuance; a new one also needs the
// complete continuation custody. It verifies no assertion, consumes nothing
// and grants no completion authority. Errors return zero metadata.
func (s *SecurityKeyCompletionService) SecurityKeyVerificationRateSource(ctx context.Context, r mfa.SecurityKeyAssertVerifyRequest) (user identity.UserID, child string, lifetime time.Duration, err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if ctx != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			user, child, lifetime = "", "", 0
		}
	}()
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return "", "", 0, invalidSecurityKeyCompletion()
	}
	state := s.state
	if !slices.Contains(state.protocol.RelyingParty.Origins, r.Origin) || r.Caller.PolicyRevision != authorization.Revision(state.native.Coordinator.AdmissionPolicy.PolicyVersion) {
		return "", "", 0, identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	lane, err := state.lanes.selectLane(bounded, r.TenantID, r.PreAuthID)
	if err != nil {
		return "", "", 0, err
	}
	grant, _, _, err := lane.source.issuer.ReadIssuanceOrigin(bounded, state.pool, r.Proof, "identity.mfa.complete")
	if err != nil {
		return "", "", 0, err
	}
	payload := grant.Payload()
	lifetime = payload.ExpiresAt.Sub(payload.IssuedAt)
	if payload.Tenant != string(r.TenantID) || payload.ID != string(r.ContinuationID) || payload.Issuer != lane.source.config.IssuerURL || lifetime < time.Second || lifetime > 5*time.Minute || lifetime%time.Microsecond != 0 {
		return "", "", 0, identity.ForbiddenError{}
	}
	if _, err := identity.ParseIdentifierID(payload.Subject); err != nil {
		return "", "", 0, identity.ForbiddenError{}
	}
	p := &securityKeyCompletionPhase{state: state, request: r, lane: lane}
	if err := p.compose(); err != nil {
		return "", "", 0, err
	}
	observed, err := p.coordinator.ObserveCommandAdmission(bounded, p.query(), p.observer())
	if err != nil {
		return "", "", 0, err
	}
	if !observed.Absent {
		return identity.UserID(payload.Subject), payload.ID, lifetime, nil
	}
	continuation, err := lane.source.authenticate(bounded, passwordSecurityKeyContinuationInput{TenantID: r.TenantID, ContinuationID: r.ContinuationID, Proof: r.Proof, PreAuthID: r.PreAuthID, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Callback: r.Callback})
	if err != nil {
		return "", "", 0, err
	}
	scope, err := continuation.continuation.Bindings()
	if err != nil || string(scope.SubjectID) != payload.Subject || string(scope.ID) != payload.ID || !scope.IssuedAt.Equal(payload.IssuedAt) || !scope.ExpiresAt.Equal(payload.ExpiresAt) {
		return "", "", 0, identity.ForbiddenError{}
	}
	return identity.UserID(payload.Subject), payload.ID, lifetime, bounded.Err()
}
