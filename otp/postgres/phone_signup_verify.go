package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"strconv"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// PhoneSignupVerifyRequest preserves native callers of the portable signup
// submission. It selects no account, destination, policy, attempt or session.
type PhoneSignupVerifyRequest = phone.SignupVerifyRequest

// PhoneSignupVerifyService composes genuine consuming OTP, kernel creation and
// session persistence in their sole native coordinator. It borrows the Send
// service and its pool; no background lifetime, private journal or store exists.
// Calls are concurrent-safe. Zero denies. This selected profile creates no
// password credential or custom attributes and does not sign in an occupant.
type PhoneSignupVerifyService struct {
	read func() *phoneSignupVerifyService
}

type phoneSignupVerifyService struct {
	sender     *SendService
	store      *Contributor
	domain     *kernel.PhoneEnrollmentDomain
	repository *kernel.Repository
	audits     *auditpg.IdentityContributor
	lifecycle  *lifecyclepg.Contributor
	effect     *sessionpg.PhoneSignupEffect
	sessions   *sessionpg.Repository
	config     SigninConfig
	issuer     otp.AttemptIssuer
}

func (s *PhoneSignupVerifyService) state() *phoneSignupVerifyService {
	if s == nil || s.read == nil {
		return nil
	}
	return s.read()
}

// NewPhoneSignupVerifyService selects signup explicitly over the real native
// public phone sender. Install checked OTP/pre-auth, creation, authorization,
// session issuance/CSRF, audit and outbox histories first. It performs no IO,
// entropy or initialization. SigninConfig supplies existing session/admission
// policy only; RequireKnownEmptyFactors is unsupported for prospective users.
func NewPhoneSignupVerifyService(send *PhoneSignupSendService, c SigninConfig) (*PhoneSignupVerifyService, error) {
	sender := send.state()
	if sender == nil || sender.owner == nil || sender.owner.store == nil || sender.owner.store.phoneSignup == nil ||
		c.Coordinator.QueryPolicy == nil || c.RequireKnownEmptyFactors || c.Issuer.MaximumDuration > sender.timeout || c.Session.MaximumDuration > sender.timeout {
		return nil, ErrInvalidConfiguration
	}
	store := *sender.owner.store
	if c.Profile.GlobalAuthorityID != store.global || c.Profile.PolicyNamespace != store.namespace {
		return nil, ErrInvalidConfiguration
	}
	store.send = nil
	issuer, ok := store.codec.issuers[c.CurrentAttemptKeyVersion]
	if !ok {
		return nil, ErrInvalidConfiguration
	}
	if c.Coordinator.AdmissionPolicy == nil {
		policy := *c.Coordinator.QueryPolicy
		c.Coordinator.AdmissionPolicy = &policy
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	s := &phoneSignupVerifyService{sender: sender, store: &store, domain: store.phoneSignup.domain, config: c, issuer: issuer}
	for _, participant := range sender.participants {
		if repository, ok := participant.(*kernel.Repository); ok {
			s.repository = repository
		}
	}
	var err error
	s.audits, err = auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	s.lifecycle, err = lifecyclepg.NewContributor()
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	s.effect, err = sessionpg.NewPhoneSignupEffect(c.Session, c.Profile)
	if err != nil || s.repository == nil || s.domain == nil {
		return nil, ErrInvalidConfiguration
	}
	s.sessions, err = sessionpg.NewRepository(sender.pool, c.Session)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	if _, err := session.NewPhoneSignupSessionIssuerWithCSRF(&phoneSignupVerifyExecution{service: s}, c.Issuer, c.CSRFKey); err != nil {
		return nil, ErrInvalidConfiguration
	}
	if _, _, err := s.coordinator(&phoneSignupVerifyExecution{service: s}); err != nil {
		return nil, err
	}
	return &PhoneSignupVerifyService{read: func() *phoneSignupVerifyService { return s }}, nil
}

func (s *phoneSignupVerifyService) coordinator(owner *phoneSignupVerifyExecution) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.repository, s.audits, s.lifecycle, s.store, owner})
	if err != nil {
		return nil, nil, ErrInvalidConfiguration
	}
	coordinator, err := kernel.NewCoordinator(s.sender.pool, registry, s.config.Coordinator)
	if err != nil {
		return nil, nil, ErrInvalidConfiguration
	}
	return coordinator, registry, nil
}

// Verify authenticates the original committed Send and exact cookie before
// allocating a server attempt. Only the ordinary session issuer releases fresh
// bearer/CSRF after its exact new commit. Invalid, stale or occupied inputs
// create neither account nor session; a failed write rolls all effects back.
// After ambiguity use RecoverVerify, never submit the code again as a retry.
func (service *PhoneSignupVerifyService) Verify(ctx context.Context, r PhoneSignupVerifyRequest) (out otp.SigninResult, err error) {
	s := service.state()
	if ctx == nil || s == nil || (otp.SigninRequest{TenantID: r.TenantID, Caller: r.Caller, Flow: r.Flow, SendCommandID: r.SendCommandID}).Validate() != nil ||
		r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount || r.Caller.Request.Action != "identity.phone.verify" {
		return out, ErrInvalidCommand
	}
	ctx, stop := context.WithTimeout(ctx, s.sender.timeout)
	defer stop()
	defer func() {
		if recover() != nil {
			out.Issuance.Token = session.Token{}
			out.Issuance.Cookie.Value = ""
			out.CSRFToken = session.CSRFToken{}
			err = ErrUnavailable
		}
	}()
	original, custody, flow, err := s.source(ctx, r.TenantID, r.Caller, r.Flow, r.SendCommandID)
	if err != nil {
		return out, err
	}
	f, _ := original.Feature()
	if err := s.requireCurrent(ctx, f.Binding, custody.authority, flow); err != nil {
		return out, err
	}
	issued, _ := custody.challenge.Bindings()
	f.Operation = kernel.PhoneSignupVerifyRegistration().Operation
	f.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		return out, ErrUnavailable
	}
	f.Binding.OperationID, f.Binding.SchemaID = f.Operation.OperationID, f.Operation.SchemaID
	f.Binding.RecordID, f.Binding.CorrelationID = string(f.Binding.CommandID), string(f.Binding.CommandID)
	f.Fields = nil
	e := &phoneSignupVerifyExecution{service: s, original: issued, authority: custody.authority}
	e.coordinator, e.registry, err = s.coordinator(e)
	if err != nil {
		return out, err
	}
	query := checkQuery(f.Binding, f.Binding.CommandID, f.Operation.OperationID, true)
	caller := s.caller(r.Caller, query)
	caller.PolicyRevision = authorization.Revision(s.config.Coordinator.AdmissionPolicy.PolicyVersion)
	observed, err := e.coordinator.ObserveCommandAdmission(ctx, query, caller)
	if err != nil {
		return out, err
	}
	if !observed.Absent {
		return out, identity.ForbiddenError{}
	}
	scope, _ := issued.Continuation.DigestScope()
	digest, err := s.store.codec.verifier.ScopeDigest(scope, issued.Digest.KeyVersion)
	if err != nil {
		return out, err
	}
	var encoded string
	if err := s.sender.pool.Raw().QueryRow(ctx, `SELECT version::text FROM `+pgx.Identifier{s.store.schema}.Sanitize()+`.challenges WHERE tenant_id=$1 AND challenge_id=$2 AND digest_key_version=$3 AND scope_digest=$4`, string(r.TenantID), string(r.SendCommandID), int64(issued.Digest.KeyVersion), digest.Value[:]).Scan(&encoded); err != nil {
		return out, custodyFailure(ctx)
	}
	version, err := strconv.ParseUint(encoded, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != encoded {
		return out, ErrUnavailable
	}
	attempt, err := s.issuer.PrepareForCommand(ctx, f.Binding, f.Operation, issued.Continuation, otp.AttemptModeConsume, version, r.Code)
	if err != nil {
		return out, err
	}
	ab, _ := attempt.Bindings()
	recovery, _ := attempt.Recovery()
	out.Recovery, err = otp.NewSigninRecovery(otp.SigninRecoveryBindings{SendCommandID: r.SendCommandID, Attempt: recovery, ExpectedVersion: version, DigestKeyVersion: issued.Digest.KeyVersion, ScopeDigest: digest.Value})
	if err != nil {
		return out, err
	}
	e.intent, err = s.creation(ctx, f.Binding, issued)
	if err != nil {
		return out, err
	}
	recordSpec, metadata, err := s.session(ctx, f.Binding, e.intent, issued, ab, custody.authority)
	if err != nil {
		return out, err
	}
	issuer, err := session.NewPhoneSignupSessionIssuerWithCSRF(e, s.config.Issuer, s.config.CSRFKey)
	if err != nil {
		return out, err
	}
	prepared, err := issuer.PreparePhoneSignup(f.Binding, recordSpec, metadata)
	if err != nil {
		return out, err
	}
	e.record, _ = prepared.Session()
	f.Fields, err = kernel.PhoneSignupCreationFields(e.intent)
	if err != nil {
		return out, err
	}
	fields, err := sessionpg.PhoneSignupSessionFields(e.record)
	if err != nil {
		return out, err
	}
	f.Fields = append(f.Fields, fields...)
	_, _, cookie, _ := r.Flow.Bindings()
	e.command, e.attempt, err = s.store.codec.MapPreAuthWithAuthority(ctx, attempt, issued.Digest.KeyVersion, f, cookie, custody.authority)
	if err != nil {
		return out, err
	}
	prepared, err = issuer.BindPhoneSignup(prepared, e.command)
	if err != nil {
		return out, err
	}
	out.Issuance, err = issuer.Issue(ctx, prepared)
	if out.Issuance.CommitOutcome == identity.CommitOutcomeCommitted {
		record, e := out.Issuance.Session.Bindings()
		if e == nil {
			out.SessionID = record.SessionID
		}
	}
	if err == nil && out.Issuance.CommitOutcome == identity.CommitOutcomeCommitted && !out.Issuance.Replayed {
		out.CSRFToken, err = prepared.CSRFToken()
	}
	return out, err
}

func (s *phoneSignupVerifyService) caller(c authorization.DecisionContext, q identity.RecoveryQuery) authorization.DecisionContext {
	return (&CheckService{policyVersion: s.config.Coordinator.QueryPolicy.PolicyVersion}).planCaller(c, q)
}

func (s *phoneSignupVerifyService) requireCurrent(ctx context.Context, b identity.CommandBinding, authority AttemptAuthority, flow nativeFlow) error {
	return (&CheckService{sender: s.sender}).requireCurrent(ctx, b, authority, flow)
}

func (s *phoneSignupVerifyService) source(ctx context.Context, tenant identity.TenantID, caller authorization.DecisionContext, flow otp.SendFlow, id identity.CommandID) (identity.Command, issuanceCustody, nativeFlow, error) {
	bad := func(err error) (identity.Command, issuanceCustody, nativeFlow, error) {
		return identity.Command{}, issuanceCustody{}, nativeFlow{}, err
	}
	kind, flowID, cookie, err := flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction {
		return bad(ErrInvalidCommand)
	}
	b := identity.CommandBinding{TenantID: tenant, AnonymousFlowID: flowID, ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind}
	q := checkQuery(b, id, "identity.phone.send-verification", true)
	record, err := s.sender.coordinator.QueryPreparedFeature(ctx, q, s.caller(caller, q), kernel.PhoneSignupSendRegistration(), s.sender.owner)
	if err != nil {
		return bad(err)
	}
	defer clear(record.InputCiphertext)
	defer clear(record.OutputCiphertext)
	input, err := s.sender.owner.store.restoreSendInitiation(ctx, record.InputBinding, record.InputCiphertext, cookie)
	if err != nil || input.suppressed {
		if err == nil {
			err = identity.ForbiddenError{}
		}
		return bad(err)
	}
	bound, _ := input.request.continuation.Bindings()
	original, selected := phoneSignupContinuation(input.request.continuation)
	origin, originalErr := original.Bindings()
	if !selected || originalErr != nil || string(origin.Binding.ID) != flowID {
		return bad(identity.ForbiddenError{})
	}
	// InputBinding versions the request-key envelope, not the phone policy
	// authenticated inside the original Send command.
	if _, _, err := s.store.phoneSignup.profile.checkOriginalTarget(ctx, tenant, origin.Binding.ID, input.binding.PolicyVersion, bound.Scope.Destination, original, input.request.issuedAt); err != nil {
		return bad(err)
	}
	root, err := s.sender.owner.mapInitiatedSend(ctx, input)
	if err != nil {
		return bad(err)
	}
	generated, _, err := s.sender.owner.RestoreFeaturePreparation(ctx, root, record.OutputGeneration, record.OutputCiphertext)
	if err != nil {
		return bad(err)
	}
	custody, native, err := s.sender.owner.store.authenticateIssuance(ctx, generated)
	if err != nil || custody.recipient != nil {
		if err == nil {
			err = identity.ForbiddenError{}
		}
		return bad(err)
	}
	return generated, custody, native, nil
}

func (s *phoneSignupVerifyService) creation(ctx context.Context, b identity.CommandBinding, issued otp.ChallengeSpec) (kernel.PhoneSignupCreationIntent, error) {
	bound, _ := issued.Continuation.Bindings()
	profile := s.store.phoneSignup.profile.read()
	number, err := profile.numberPolicy.Canonicalize(ctx, bound.Scope.Destination.Value())
	if err != nil {
		return kernel.PhoneSignupCreationIntent{}, err
	}
	n, err := number.Record()
	if err != nil {
		return kernel.PhoneSignupCreationIntent{}, err
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		return kernel.PhoneSignupCreationIntent{}, ErrUnavailable
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return kernel.PhoneSignupCreationIntent{}, ErrUnavailable
	}
	creation := b
	creation.OperationID, creation.UserID, creation.AnonymousFlowID, creation.RecordID = "identity.user.create", identity.UserID(user), "", ""
	creation.SchemaID, creation.SchemaVersion = "phone-signup-structural", 1
	return kernel.PhoneSignupCreationIntent{Creation: identity.CreateUserCommand{Binding: creation, Status: identity.StatusActive},
		Identifier: identity.Identifier{ID: identity.IdentifierID(id), UserID: identity.UserID(user), Kind: identity.IdentifierPhone, CanonicalValue: n.E164, DisplayValue: n.Display,
			Version: 1, NormalizationProfile: n.Profile.ID, NormalizationVersion: n.Profile.Version}, EnrollmentCommandID: identity.CommandID(bound.Scope.ChallengeID)}, nil
}

func (s *phoneSignupVerifyService) session(ctx context.Context, b identity.CommandBinding, i kernel.PhoneSignupCreationIntent, issued otp.ChallengeSpec, attempt otp.AttemptBindings, authority AttemptAuthority) (session.SessionSpec, session.OTPAuthentication, error) {
	bad := func() (session.SessionSpec, session.OTPAuthentication, error) {
		return session.SessionSpec{}, session.OTPAuthentication{}, ErrInvalidCommand
	}
	bound, _ := issued.Continuation.Bindings()
	original, _ := bound.Authorization.PreAuthTransaction()
	flow, _ := original.Bindings()
	var now time.Time
	if err := s.sender.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return bad()
	}
	now = now.UTC().Truncate(time.Microsecond)
	id, err := identity.NewCommandID()
	if err != nil {
		return bad()
	}
	family, err := identity.NewCommandID()
	if err != nil {
		return bad()
	}
	keys, err := kernel.KernelAuthorityKeys(authority.Directory.Query, i.Identifier.UserID)
	if err != nil {
		return bad()
	}
	sk, err := sessionpg.SessionAuthorityKeys(b.TenantID, i.Identifier.UserID, string(family), string(id))
	if err != nil {
		return bad()
	}
	policy := authoritypg.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), SubjectID: authorization.SubjectID(i.Identifier.UserID), PolicyNamespace: s.store.namespace}
	policyKey, err := policy.Key()
	if err != nil {
		return bad()
	}
	bind := func(key string, version uint64) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: version}
	}
	vector, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind(keys.Global, authority.Directory.GlobalVersion), Tenant: bind(keys.Tenant, authority.Directory.TenantVersion),
		User: bind(keys.User, 1), Identifier: bind(keys.Identifier, 1), Credential: bind(keys.Credential, 1), Authorization: bind(policyKey, 1), Session: bind(sk.Session, 1), SessionFamily: bind(sk.Family, 1)})
	if err != nil {
		return bad()
	}
	until := minTime(issued.ExpiresAt, flow.Binding.ExpiresAt)
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: b.CommandID, SendCommandID: i.EnrollmentCommandID, ChallengeID: string(i.EnrollmentCommandID), AttemptID: string(attempt.AttemptID),
		IdentifierID: i.Identifier.ID, IdentifierKind: identity.IdentifierPhone, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now, ValidUntil: until})
	if err != nil {
		return bad()
	}
	return session.SessionSpec{SessionID: string(id), FamilyID: string(family), TenantID: b.TenantID, UserID: i.Identifier.UserID, Audience: s.config.Profile.Audience, Version: 1, FamilyVersion: 1,
		Remember: bound.RememberPolicy, Authority: vector, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationOTP}, IssuedAt: now, LastActivityAt: now}, metadata, nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// RecoverVerify authenticates original cookie/Send custody and current disclosure
// policy, then reconciles the original consuming command without a code. Its
// result is metadata only: it never recreates or returns session credentials.
func (service *PhoneSignupVerifyService) RecoverVerify(ctx context.Context, r otp.SigninRecoveryRequest) (out otp.SigninResult, err error) {
	s := service.state()
	if ctx == nil || s == nil || r.UserID != "" || r.Validate() != nil || r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount {
		return out, ErrInvalidCommand
	}
	ctx, stop := context.WithTimeout(ctx, s.sender.timeout)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = otp.SigninResult{}, ErrUnavailable
		}
		if cause := identity.UncommittedCause(ctx, out.Issuance.CommitOutcome); cause != nil {
			out, err = otp.SigninResult{}, cause
		}
	}()
	b, _ := r.Recovery.Bindings()
	original, custody, _, err := s.source(ctx, r.TenantID, r.Caller, r.Flow, b.SendCommandID)
	if err != nil {
		return out, err
	}
	f, _ := original.Feature()
	current, err := s.store.readInitiatingAuthority(ctx, f.Binding)
	if err != nil || current != custody.authority {
		if err == nil {
			err = identity.ForbiddenError{}
		}
		return out, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(b.Attempt.Fingerprint))
	defer clear(raw)
	if err != nil || len(raw) != 32 {
		return out, ErrInvalidCommand
	}
	plan := kernel.OTPAttemptPlan{AttemptID: string(b.Attempt.AttemptID), AttemptFingerprint: [32]byte(raw), FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion, ChallengeID: string(b.SendCommandID),
		ScopeDigest: b.ScopeDigest, DigestKeyVersion: b.DigestKeyVersion, ExpectedVersion: b.ExpectedVersion, Mode: kernel.OTPConsume}
	owner := &phoneSignupVerifyExecution{service: s}
	coordinator, _, err := s.coordinator(owner)
	if err != nil {
		return out, err
	}
	q := checkQuery(f.Binding, b.Attempt.CommandID, "identity.phone.verify", true)
	receipt, err := coordinator.RecoverOTPFeatureCommand(ctx, q, plan, s.caller(r.Caller, q))
	if receipt.Outcome == 0 {
		return out, err
	}
	var sessionID string
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		retained, readErr := s.sessions.ReadPhoneSignupIdentity(ctx, receipt.Binding)
		if readErr != nil {
			return out, ErrUnavailable
		}
		sessionID = retained.SessionID
	}
	after, checkErr := s.store.readInitiatingAuthority(ctx, f.Binding)
	if checkErr != nil || after != current {
		if checkErr == nil {
			checkErr = identity.ForbiddenError{}
		}
		return out, checkErr
	}
	out.SessionID = sessionID
	out.Issuance = session.IssueResult{CommandID: b.Attempt.CommandID, CommitOutcome: receipt.Outcome, Replayed: true}
	out.Recovery = r.Recovery
	return out, err
}

func (*PhoneSignupVerifyService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.PhoneSignupVerifyService(redacted)"))
}
func (*PhoneSignupVerifyService) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (*PhoneSignupVerifyService) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
