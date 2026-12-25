package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const phoneMFAProfile = "mfa-continuation"

// PhoneMFAChallengeConfig explicitly selects SMS-code signin followed by the
// recipient's confirmed TOTP. Lifetime is whole seconds, at most five minutes,
// and is further capped by the original SMS and browser deadlines. Issuer
// retains its own signing, replay-key and clock ownership; its Audience must
// equal the signin session audience. This is configuration, not request data.
type PhoneMFAChallengeConfig struct {
	Lifetime    time.Duration
	MaxAttempts uint32
	IssuerURL   string
	Issuer      issuerpg.IssuerConfig
}

// Format redacts deployment and key configuration for every verb.
func (PhoneMFAChallengeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.PhoneMFAChallengeConfig(redacted)"))
}

// MarshalJSON denies implicit export of signing configuration.
func (PhoneMFAChallengeConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText denies implicit textual export or map-key use.
func (PhoneMFAChallengeConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

type phoneMFAComposition struct {
	lifetime        time.Duration
	maxAttempts     uint32
	issuerURL       string
	issuer          *issuerpg.Issuer
	repo            *kernel.Repository
	audits          kernel.Contributor
	lifecycle       kernel.Contributor
	recovery        *kernel.Coordinator
	factors         *mfapg.TOTPFactorReader
	maximumDuration time.Duration
}

// phoneMFAInvocation is one Signin call's prepared continuation and child.
// It lives only on that call's private Contributor copy and registry.
type phoneMFAInvocation struct {
	command       identity.Command
	attempt       kernel.OTPAttemptPlan
	plan          kernel.MFAContinuationPlan
	continuation  mfa.PartialAuthContinuation
	issuance      issuerpg.PreparedIssuance
	directory     kernel.DirectoryAuthorityAdmission
	authorization uint64
	issuer        *issuerpg.Issuer
	custody       phoneMFASigninCustody
}

// NewPhoneMFASigninService selects phone SMS-code signin with a non-final MFA
// continuation for recipients with confirmed TOTP. Known-empty factor state
// keeps the existing single-factor session; any other enrolled state without
// confirmed TOTP denies. No session is issued before second-factor completion.
// Install the phone continuation-origin and confirmed-TOTP index histories and
// the complete capability issuance history before use. Pool, envelope and
// policies are borrowed and must outlive bounded concurrent calls.
func NewPhoneMFASigninService(pool *database.Pool, c PhoneSigninConfig, m PhoneMFAChallengeConfig, crypto *envelope.Service) (*PhoneSigninService, error) {
	// Enrolled recipients complete in the MFA owner, which records no phone
	// method, so a selected last-login history would be silently partial.
	if !phoneMFALastLoginUnselected(c.Signin) {
		return nil, ErrInvalidConfiguration
	}
	u, err := url.Parse(m.IssuerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || len(m.IssuerURL) > 2048 ||
		m.Lifetime < time.Second || m.Lifetime > 5*time.Minute || m.Lifetime%time.Second != 0 || m.MaxAttempts < 1 || m.MaxAttempts > 100 || m.Issuer.Audience != c.Signin.Profile.Audience {
		return nil, ErrInvalidConfiguration
	}
	s, err := NewPhoneSigninService(pool, c, crypto)
	if err != nil {
		return nil, err
	}
	issuer, err := issuerpg.NewIssuer(m.Issuer)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	repo, err := kernel.NewRepository(s.sender.pool, kernel.Config{MaximumDuration: s.sender.timeout})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	factors, err := mfapg.NewTOTPFactorReader(s.sender.pool, min(s.sender.timeout, 5*time.Second))
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	// The MFA challenge command carries no CAPTCHA evidence, so a
	// CAPTCHA-composed signin is refused rather than silently unprotected.
	if s.signin.captcha != nil || s.signin.owner.signin.captcha != nil {
		return nil, ErrInvalidConfiguration
	}
	s.signin.owner.signin.phoneMFA = true
	composition := &phoneMFAComposition{lifetime: m.Lifetime, maxAttempts: m.MaxAttempts, issuerURL: m.IssuerURL, issuer: issuer, repo: repo, audits: audits, lifecycle: lifecycle, factors: factors, maximumDuration: min(s.sender.timeout, 5*time.Second)}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audits, lifecycle, s.signin.owner, issuer})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	composition.recovery, err = kernel.NewCoordinator(s.sender.pool, registry, s.signin.config.Coordinator)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	s.signin.phoneMFA = composition
	return s, nil
}

// readPhoneMFAFactors observes the recipient's factor generation. Enrolled
// state must already carry a confirmed TOTP: the kernel's counted callback
// reports every fence error as Unavailable, so a missing factor is denied here,
// before any attempt, while the in-phase fences still guard later changes.
func (s *SigninService) readPhoneMFAFactors(ctx context.Context, recipient kernel.RecipientRecord) (uint64, bool, error) {
	state, err := mfapg.ReadPhoneOTPMFASigninFactors(ctx, s.sender.pool, recipient.Query.TenantID, recipient.User.ID, s.phoneMFA.maximumDuration)
	if err != nil {
		return 0, false, err
	}
	enrolled := state.RequireEmailRecovery(recipient.Query.TenantID, recipient.User.ID) != nil
	if enrolled {
		// The reader's confirmed-TOTP selection is read-only: no secret is
		// decrypted and no replay or attempt state changes.
		if _, err := s.phoneMFA.factors.SelectForPhoneRecovery(ctx, recipient.Query.TenantID, recipient.User.ID); err != nil {
			return 0, false, err
		}
	}
	return state.Version(), enrolled, nil
}

// requireUnchangedPhoneMFAFactors repeats the observation after policy
// evaluation, so a generation change during authorization denies before the
// kernel instead of surfacing as an ambiguous counted-callback failure.
func (s *SigninService) requireUnchangedPhoneMFAFactors(ctx context.Context, recipient kernel.RecipientRecord, version uint64, enrolled bool) error {
	current, stillEnrolled, err := s.readPhoneMFAFactors(ctx, recipient)
	if err != nil {
		return err
	}
	if current != version || stillEnrolled != enrolled {
		return identity.ForbiddenError{}
	}
	return nil
}

// signinPhoneMFA freezes one continuation and its child before admission, then
// consumes SMS/pre-auth and persists both in the sole coordinator Work. Only an
// error-free original commit transfers the child proof.
func (s *SigninService) signinPhoneMFA(ctx context.Context, r otp.SigninRequest, spec identity.FeatureCommandSpec, attempt otp.AttemptCommand, digestVersion uint32, custody issuanceCustody, factor, authority uint64, recovery otp.SigninRecovery) (otp.SigninResult, error) {
	m := s.phoneMFA
	out := otp.SigninResult{Recovery: recovery, Issuance: session.IssueResult{CommandID: spec.Binding.CommandID, CommitOutcome: identity.CommitOutcomeUnknown}}
	recipient := *custody.recipient
	issued, _ := custody.challenge.Bindings()
	original, _ := issued.Continuation.Bindings()
	preauth, ok := original.Authorization.PreAuthTransaction()
	if !ok {
		return out, identity.ForbiddenError{}
	}
	flow, err := preauth.Bindings()
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	rb, err := recovery.Bindings()
	if err != nil {
		return out, ErrInvalidCommand
	}
	fingerprint, err := base64.RawURLEncoding.Strict().DecodeString(string(rb.Attempt.Fingerprint))
	defer clear(fingerprint)
	if err != nil || len(fingerprint) != 32 {
		return out, ErrInvalidCommand
	}
	var now time.Time
	if err := s.sender.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return out, custodyFailure(ctx)
	}
	at := now.UTC().Truncate(time.Second)
	until := issued.ExpiresAt
	if flow.Binding.ExpiresAt.Before(until) {
		until = flow.Binding.ExpiresAt
	}
	until = until.UTC().Truncate(time.Second)
	expires := at.Add(m.lifetime)
	if until.Before(expires) {
		expires = until
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, ErrUnavailable
	}
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: mfa.ContinuationID(id), PrimaryProofID: auth.ProofID(spec.Binding.CommandID), PrimaryProofDigest: [32]byte(fingerprint), PrimaryProofExpiresAt: until, TenantID: spec.Binding.TenantID, SubjectID: identity.SubjectID(recipient.User.ID), SourcePreAuthID: flow.Binding.ID, Origin: flow.Binding.Intent.Origin, AllowedMethods: []string{"totp"}, PolicyVersion: spec.Binding.PolicyVersion, FactorVersion: factor, RememberPolicy: original.RememberPolicy, Purpose: "identity.mfa.complete", Audience: s.owner.signin.profile.Audience, IssuedAt: at, ExpiresAt: expires, MaxAttempts: m.maxAttempts, AttemptsRemaining: m.maxAttempts, State: mfa.Pending, Version: 1})
	if err != nil {
		// The original SMS or browser deadline leaves no positive child lifetime.
		return out, identity.ForbiddenError{}
	}
	scope, err := continuation.ScopeDigest()
	if err != nil {
		return out, ErrInvalidCommand
	}
	payload, err := continuation.CapabilityPayload(m.issuerURL)
	if err != nil {
		return out, ErrInvalidCommand
	}
	prepared, err := m.issuer.PrepareMFAContinuation(ctx, spec.Binding, payload)
	if err != nil {
		return out, err
	}
	issue, err := prepared.Plan()
	if err != nil {
		return out, ErrInvalidCommand
	}
	_, _, cookie, _ := r.Flow.Bindings()
	command, attemptPlan, err := s.owner.codec.mapPhoneMFASigninCommand(ctx, attempt, digestVersion, spec, cookie, custody, scope, factor)
	if err != nil {
		return out, err
	}
	challenge := kernel.MFAContinuationPlan{ID: id, UserID: recipient.User.ID, ScopeDigest: scope, PolicyVersion: spec.Binding.PolicyVersion, FactorVersion: factor, IssuedAt: at, ExpiresAt: expires}
	owned := *s.owner
	owned.phoneMFAInvocation = &phoneMFAInvocation{command: command, attempt: attemptPlan, plan: challenge, continuation: continuation, issuance: prepared, directory: custody.authority.Directory, authorization: authority, issuer: m.issuer, custody: phoneMFASigninCustody{recipient: recipient, scope: scope, factor: factor}}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{m.repo, m.audits, m.lifecycle, &owned, m.issuer})
	if err != nil {
		return out, ErrInvalidConfiguration
	}
	coordinator, err := kernel.NewCoordinator(s.sender.pool, registry, s.config.Coordinator)
	if err != nil {
		return out, ErrInvalidConfiguration
	}
	plan, err := otpFeaturePlan(registry, &owned, command, attemptPlan, "authentication_attempt", "phone.signin.mfa-challenge", "mfa.challenge.created.v1")
	if err != nil {
		return out, err
	}
	plan.MFAContinuation, plan.CapabilityIssuance = &challenge, &issue
	b := spec.Binding
	plan, err = coordinator.PrepareOTPReservationPlan(b, command, plan)
	if err != nil {
		return out, err
	}
	receipt, err := coordinator.RecordOTPAttemptDenial(ctx, b, command, plan)
	charged := chargedSigninDenial(receipt, err)
	var conflict identity.ConflictError
	if receipt.Outcome == identity.CommitOutcomeConflict && errors.As(err, &conflict) {
		var reserved kernel.Reservation
		reserved, receipt, err = coordinator.ReserveOTPCommand(ctx, b, command, plan)
		if err == nil && reserved != (kernel.Reservation{}) {
			receipt, err = applyPhoneMFA(ctx, coordinator, reserved, b, command)
		} else if reserved == (kernel.Reservation{}) {
			out.Issuance.Replayed = true
		}
	}
	result, err := phoneMFAResult(ctx, out, b, receipt, err, continuation, prepared)
	if err != nil && charged && result.Issuance.CommitOutcome == identity.CommitOutcomeNotCommitted {
		err = otp.SigninDeniedError{CommandID: b.CommandID}
	}
	return result, err
}

func applyPhoneMFA(ctx context.Context, coordinator *kernel.Coordinator, reserved kernel.Reservation, b identity.CommandBinding, command identity.Command) (identity.CommandResult, error) {
	w, err := coordinator.Begin(ctx, reserved)
	if err != nil {
		return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, err
	}
	// Abort after Commit is a no-op; on early exit it rolls back the Work.
	defer func() { _, _ = coordinator.Abort(w, identity.UnavailableError{}) }()
	receipt, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return coordinator.Abort(w, err)
	}
	return coordinator.Commit(w, receipt)
}

func phoneMFAResult(ctx context.Context, out otp.SigninResult, b identity.CommandBinding, receipt identity.CommandResult, dependency error, continuation mfa.PartialAuthContinuation, prepared issuerpg.PreparedIssuance) (otp.SigninResult, error) {
	if receipt.Validate() != nil || receipt.Binding != b || receipt.Feature == nil || receipt.Feature.Operation != phoneSigninOperation(identity.FeatureSubjectAnonymousFlow) {
		// A pre-admission denial, such as a failed factor fence, has no
		// command receipt; keep its definite error instead of Unknown.
		var forbidden identity.ForbiddenError
		if errors.As(dependency, &forbidden) {
			return out, identity.ForbiddenError{}
		}
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	out.Issuance.CommitOutcome, out.Issuance.RetryAfter = receipt.Outcome, receipt.RetryAfter
	switch receipt.Outcome {
	case identity.CommitOutcomeCommitted:
	case identity.CommitOutcomeNotCommitted:
		return out, identity.NotCommittedError{CommandID: b.CommandID}
	case identity.CommitOutcomeConflict:
		return out, identity.ConflictError{CommandID: b.CommandID}
	case identity.CommitOutcomeInProgress:
		return out, identity.InProgressError{CommandID: b.CommandID, RetryAfter: receipt.RetryAfter}
	case identity.CommitOutcomeUnknown, identity.CommitOutcomeInvalid:
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	default:
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	var proof capability.Proof
	if dependency == nil && ctx.Err() == nil && !out.Issuance.Replayed {
		err := prepared.TransferForDelivery(ctx, 0, func(_ context.Context, raw []byte) error {
			var e error
			proof, e = capability.ParseProof(string(raw), capability.DefaultLimits())
			return e
		})
		if err != nil {
			proof = capability.Proof{}
			dependency = ErrUnavailable
		}
	}
	result, err := otp.NewMFASigninResult(out.Issuance, out.Recovery, continuation, proof)
	if err != nil {
		return out, ErrUnavailable
	}
	if dependency != nil {
		return result, dependency
	}
	return result, ctx.Err()
}

// recoverPhoneMFA reconciles original phone-MFA history through the selected
// registry. It never compares a code, renews scope or redelivers child proof.
func (s *SigninService) recoverPhoneMFA(ctx context.Context, r otp.SigninRecoveryRequest, custody issuanceCustody, q identity.RecoveryQuery, plan kernel.OTPAttemptPlan) (otp.SigninResult, bool, error) {
	m := s.phoneMFA
	caller := s.source.planCaller(r.Caller, q)
	challenge, record, found, err := m.recovery.QueryPhoneOTPMFAChallenge(ctx, q, caller)
	if err != nil && !found {
		// A retained definite denial was observed and its plan has no
		// continuation: it is ordinary single-factor history. Anything else,
		// including a refused disclosure, failed classification; never guess.
		if record.Outcome == identity.CommitOutcomeNotCommitted && record.Feature != nil && *record.Feature == s.owner.signin.operation(identity.FeatureSubjectAnonymousFlow) && record.Binding.CommandID == q.CommandID && record.Binding.TenantID == q.TenantID {
			return otp.SigninResult{}, false, nil
		}
		return otp.SigninResult{}, true, err
	}
	if !found {
		return otp.SigninResult{}, false, nil
	}
	epoch, err := s.authorizeRecipient(ctx, r.Caller, *custody.recipient, true, phoneMFAProfile)
	if err != nil {
		return otp.SigninResult{}, true, err
	}
	receipt, err := m.recovery.RecoverOTPFeatureCommand(ctx, q, plan, caller)
	if receipt.Feature == nil {
		return otp.SigninResult{}, true, err
	}
	rb, _ := r.Recovery.Bindings()
	out := otp.SigninResult{Recovery: r.Recovery, Issuance: session.IssueResult{CommandID: rb.Attempt.CommandID, CommitOutcome: receipt.Outcome, Replayed: true, RetryAfter: receipt.RetryAfter}}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, true, err
	}
	if challenge == (kernel.MFAContinuationPlan{}) {
		challenge, record, _, err = m.recovery.QueryPhoneOTPMFAChallenge(ctx, q, caller)
		if err != nil {
			return out, true, err
		}
	}
	continuation, e := mfapg.ReadPhoneOTPContinuation(ctx, s.sender.pool, kernel.OTPReservationBinding{Command: record.Binding, Plan: plan}, challenge, m.maximumDuration)
	if e != nil {
		return out, true, ErrUnavailable
	}
	current, e := s.authorizeRecipient(ctx, r.Caller, *custody.recipient, true, phoneMFAProfile)
	if e != nil {
		return out, true, e
	}
	if current != epoch {
		return out, true, identity.ForbiddenError{}
	}
	result, e := otp.NewMFASigninResult(out.Issuance, r.Recovery, continuation, capability.Proof{})
	if e != nil {
		return out, true, ErrUnavailable
	}
	return result, true, err
}

// ValidatePhoneOTPMFAChallenge is pure: retained phone-MFA custody must select
// the same user, factor generation and scope digest as the frozen challenge,
// and a live invocation must match its own prepared continuation exactly.
func (p *Contributor) ValidatePhoneOTPMFAChallenge(command identity.Command, m kernel.MFAContinuationPlan) error {
	if p == nil || p.signin == nil || !p.signin.phoneMFA {
		return ErrInvalidCommand
	}
	spec, ok := command.Feature()
	if !ok {
		return ErrInvalidCommand
	}
	plan, err := p.phoneMFAAttemptPlan(spec)
	if err != nil {
		return err
	}
	c, err := p.codec.restorePhoneMFASignin(command, plan, false)
	if err != nil || c.recipient.User.ID != m.UserID || c.factor != m.FactorVersion || c.scope != m.ScopeDigest || spec.Binding.PolicyVersion != m.PolicyVersion {
		return ErrInvalidCommand
	}
	if i := p.phoneMFAInvocation; i != nil && (command != i.command || m != i.plan) {
		return ErrInvalidCommand
	}
	return nil
}

func (p *Contributor) phoneMFAAttemptPlan(spec identity.FeatureCommandSpec) (kernel.OTPAttemptPlan, error) {
	var version uint64
	for _, f := range spec.Fields {
		if f.Name == "otp.digest-key-version" && f.Value.Kind == identity.FeatureUint64 {
			version = f.Value.Uint64
		}
	}
	retained, err := p.codec.restoreRecord(spec)
	if err != nil || version == 0 || version > uint64(^uint32(0)) {
		return kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	return p.codec.recordPlan(retained, uint32(version))
}

func (p *Contributor) validatePhoneMFASigninCommand(command identity.Command, plan kernel.CommandPlan) error {
	f, ok := command.Feature()
	if p == nil || p.signin == nil || !p.signin.phoneMFA || !ok || f.Operation != phoneSigninOperation(identity.FeatureSubjectAnonymousFlow) || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() || plan.Feature.Operation != f.Operation || plan.OTP == nil || plan.OTP.Mode != kernel.OTPConsume || plan.SubjectType != "authentication_attempt" || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "mfa.challenge.created.v1"}) || len(plan.Audits) != 1 || plan.Audits[0].EventType != "phone.signin.mfa-challenge" || plan.MFAContinuation == nil || plan.CapabilityIssuance == nil || plan.IdentifierAdmission != nil || plan.RiskEvidence != nil || plan.CommandCounters != nil || plan.CaptchaEvidence != nil || plan.CaptchaReplayReservation || plan.Capability != nil || plan.Delivery != nil || plan.MFACompletion != nil {
		return ErrInvalidCommand
	}
	if i := p.phoneMFAInvocation; i != nil {
		expected, err := i.issuance.Plan()
		if err != nil || !reflect.DeepEqual(expected, *plan.CapabilityIssuance) || *plan.OTP != i.attempt {
			return ErrInvalidCommand
		}
	}
	if err := p.ValidateOTPAttemptCommand(command, *plan.OTP); err != nil {
		return err
	}
	return p.ValidatePhoneOTPMFAChallenge(command, *plan.MFAContinuation)
}

// applyPhoneMFASignin persists the original continuation and stages its child
// after the coordinator checked the same consuming SMS reservation. It repeats
// directory, recipient and policy authority; no session is written.
func (p *Contributor) applyPhoneMFASignin(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	i := p.phoneMFAInvocation
	if ctx == nil || i == nil || command != i.command {
		return identity.FeatureReceipt{}, ErrInvalidCommand
	}
	f, _ := command.Feature()
	b, registration, transition, err := w.FeatureScope(p)
	if err != nil || b != f.Binding || registration.Operation != f.Operation || transition.BeforeVersion != 0 || transition.AfterVersion != 0 {
		return identity.FeatureReceipt{}, ErrInvalidCommand
	}
	checked, err := w.OTPConsumption(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	// The coordinator validated this exact command against the invocation's
	// custody before admission; reuse that authenticated recipient here.
	if checked.Plan != i.attempt || checked.Command != b {
		return identity.FeatureReceipt{}, ErrInvalidCommand
	}
	c := i.custody
	if err := p.requireSigninRecipient(c.recipient); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, i.directory); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := w.RequireRecipient(ctx, p, c.recipient); err != nil {
		return identity.FeatureReceipt{}, err
	}
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), SubjectID: authorization.SubjectID(c.recipient.User.ID), PolicyNamespace: p.namespace}
	if err := authoritypg.RequireAuthority(ctx, w, scope, i.authorization, p.codec.maximumDuration); err != nil {
		if errors.Is(err, authoritypg.ErrAuthorityDenied) {
			return identity.FeatureReceipt{}, identity.ForbiddenError{}
		}
		return identity.FeatureReceipt{}, err
	}
	if err := mfapg.PersistPhoneOTPContinuation(ctx, w, p, command, i.continuation); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := i.issuer.Stage(ctx, w, i.issuance); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requirePhoneMFAPending(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: f.Operation}, nil
}

// admitPhoneMFASignin binds input admission to this invocation's exact command.
// Primary, browser and factor fences remain in the counted/reservation phases.
func (p *Contributor) admitPhoneMFASignin(ctx context.Context, w kernel.Work, command identity.Command) error {
	f, ok := command.Feature()
	if ctx == nil || !ok || command != p.phoneMFAInvocation.command {
		return ErrInvalidCommand
	}
	b, registration, _, err := w.FeatureScope(p)
	if err != nil || b != f.Binding || registration.Operation != f.Operation {
		return ErrInvalidCommand
	}
	return ctx.Err()
}

func (p *Contributor) requirePhoneMFAPending(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.phoneMFAInvocation.continuation.RequirePending(now)
}

// recoverPhoneMFASignin requires the consuming OTP and MFA continuation owners
// to agree on the original command. Disagreement stays Unknown.
func (p *Contributor) recoverPhoneMFASignin(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	status, err := p.recoverConsuming(ctx, w)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	stored, err := mfapg.RecoverPhoneOTPContinuation(ctx, w, p)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if status != stored {
		return kernel.RecoveryUnknown, nil
	}
	return status, nil
}

var _ kernel.PhoneOTPMFAChallengeContributor = (*Contributor)(nil)

func phoneMFALastLoginUnselected(c SigninConfig) bool {
	return c.LastLoginMethod == nil && c.LastLoginMethodID == ""
}
