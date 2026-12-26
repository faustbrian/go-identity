package postgres

import (
	"context"
	"errors"
	"fmt"

	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// ContributorConfig is trusted composition configuration for native pre-auth
// denial and consuming execution. Schema contains challenge/lockout storage. Codec is an
// immutable owned codec; GlobalAuthorityID and UserPolicyNamespace select the
// actual deployment and authorization owner, not request-selected namespaces.
// LockoutKey is dedicated and stable across code rotations. PreAuth and its
// retained cookie keys select installed session-owned original flow authority.
// Constructor copies keys and performs no IO. Do not mutate input concurrently.
type ContributorConfig struct {
	Schema, GlobalAuthorityID, UserPolicyNamespace string
	Codec                                          *AttemptCodec
	LockoutKey                                     [32]byte
	PreAuth                                        sessionpg.Config
	PreAuthCookieKeys                              map[uint32][]byte
}

// Format redacts all configuration and keys.
func (ContributorConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.ContributorConfig(redacted)"))
}

// MarshalJSON denies secret configuration export.
func (ContributorConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText denies secret configuration export.
func (ContributorConfig) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// Contributor implements coordinator-owned metered checks, counted denial,
// reservation, protected consumption and recovery. It owns no pool, transaction, retry, hook,
// goroutine or independent replay log. Enlist the exact returned pointer;
// ordinary instances are immutable and concurrent-safe, phase handles are
// serial-use. The explicit phone-recovery constructor instead owns one
// invocation's bounded mutable preparation and must not be shared by requests.
//
// The denial entry point returns Unchanged (rollback) for correct codes; only
// the separate reservation/protected execution path can consume them atomically.
// Authenticated-session execution requires explicit NewContributorWithSession
// configuration. Metered checks grant no authentication proof; complete login
// composition remains under development.
type Contributor struct {
	schema, global, namespace string
	codec                     *AttemptCodec
	lockout                   lockoutProfile
	preauth                   *preAuthProfile
	session                   *sessionAdmissionProfile
	send                      *preparedSendProfile
	initiation                *sendInitiationProfile
	signin                    *signinProfile
	emailVerification         *emailVerificationProfile
	emailVerify               *emailVerificationPhase
	emailChange               *emailChangeSendProfile
	emailChangeDomain         *emailVerificationProfile
	phoneConfirmation         *phoneEnrollmentConfirmation
	phoneSignin               *phoneSigninProfile
	phoneSignup               *phoneSignupSendOwner
	phoneRecovery             *phoneRecoveryProfile
	phoneMFAInvocation        *phoneMFAInvocation
	emailOTPReset             bool
	firstPassword             *firstPasswordProfile
	firstPasswordConfirmation *firstPasswordConfirmation
	sendCaptcha               *SendCaptchaConfig
}

var _ kernel.OTPAttemptContributor = (*Contributor)(nil)

// NewContributor validates and copies native configuration without accessing
// services. Invalid/zero inputs return nil and redacted ErrInvalidConfiguration.
// Install the OTP and lockout migrations and exact lockout key binding before
// use. Consuming execution additionally requires ConsumingMigrationSource and
// session PreAuthReleaseMigrationSource. Missing storage or mismatched binding fails closed.
func NewContributor(c ContributorConfig) (*Contributor, error) {
	return newContributor(c, nil)
}

func newContributor(c ContributorConfig, sessionConfig *SessionAdmissionConfig) (*Contributor, error) {
	return newContributorWithFirstPassword(c, sessionConfig, nil)
}

func newContributorWithFirstPassword(c ContributorConfig, sessionConfig *SessionAdmissionConfig, first *firstPasswordProfile) (*Contributor, error) {
	if !validSchema(c.Schema) || c.Codec == nil || c.Codec.crypto == nil ||
		(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: "validation"}).Validate() != nil ||
		(authoritypg.AuthorityScope{TenantID: "validation", SubjectID: "validation", PolicyNamespace: c.UserPolicyNamespace}).Validate() != nil {
		return nil, ErrInvalidConfiguration
	}
	l, err := newLockoutProfile(c.LockoutKey)
	if err != nil {
		return nil, err
	}
	s, err := newSessionAdmissionProfile(sessionConfig, c.GlobalAuthorityID, c.UserPolicyNamespace)
	if err != nil {
		return nil, err
	}
	var p *preAuthProfile
	if c.PreAuth != (sessionpg.Config{}) || len(c.PreAuthCookieKeys) != 0 || s == nil && first == nil {
		p, err = newPreAuthProfile(c.PreAuth, c.PreAuthCookieKeys)
		if err != nil {
			return nil, err
		}
	}
	return &Contributor{schema: c.Schema, global: c.GlobalAuthorityID, namespace: c.UserPolicyNamespace, codec: c.Codec, lockout: l, preauth: p, session: s, firstPassword: first}, nil
}

// Format redacts retained secret configuration, including nil receivers.
func (*Contributor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.Contributor(redacted)"))
}

// MarshalJSON denies retained key export.
func (*Contributor) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText denies retained key export.
func (*Contributor) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// Descriptor is the fixed pure identity expected by the kernel OTP protocol.
func (*Contributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/otp/postgres", ContractID: "identity.otp.store", Version: 1}
}

// ValidateOTPAttemptCommand authenticates original command/code binding and
// frozen authority locally, without SQL or a challenge comparison. This profile
// requires consuming mode or the exact native check schema and original custody with its separate
// bearer under an explicitly configured pre-auth or session profile.
// Legacy/ID-only and unrelated check profiles deny rather than borrow fresh authority.
func (p *Contributor) ValidateOTPAttemptCommand(command identity.Command, plan kernel.OTPAttemptPlan) error {
	_, _, err := p.original(command, plan)
	return err
}

func (p *Contributor) original(command identity.Command, plan kernel.OTPAttemptPlan) (otp.AttemptCommand, AttemptAuthority, error) {
	// Reached from the kernel's context-free validation callbacks; the
	// decryption and authentication are bounded by the codec maximum.
	//glippy:ignore context/no-background -- context-free kernel validation path, bounded by codec maximum
	return p.originalContext(context.Background(), command, plan)
}

func (p *Contributor) originalContext(ctx context.Context, command identity.Command, plan kernel.OTPAttemptPlan) (otp.AttemptCommand, AttemptAuthority, error) {
	if p != nil && p.firstPasswordConfirmation != nil {
		return p.firstPasswordOriginalContext(ctx, command, plan)
	}
	bad := func() (otp.AttemptCommand, AttemptAuthority, error) {
		return otp.AttemptCommand{}, AttemptAuthority{}, countedRestoreFailure(ctx)
	}
	if ctx == nil {
		return otp.AttemptCommand{}, AttemptAuthority{}, ErrInvalidCommand
	}
	if p == nil || p.codec == nil || plan.Mode != kernel.OTPConsume && plan.Mode != kernel.OTPCheck {
		return bad()
	}
	spec, ok := p.attemptSpec(command)
	if !ok {
		return bad()
	}
	if plan.Mode == kernel.OTPCheck && spec.Operation != checkOperation(spec.Operation.SubjectRequirement) {
		return bad()
	}
	authority, err := p.codec.restoreAuthorityContext(ctx, spec)
	if err != nil || authority.Directory.Query.GlobalAuthorityID != p.global || spec.Binding.UserID != "" && authority.UserAuthorization.Scope.PolicyNamespace != p.namespace {
		return bad()
	}
	a, err := p.codec.restoreAttemptContext(ctx, command, plan)
	if err != nil {
		return bad()
	}
	bounded, stop := context.WithTimeout(ctx, p.codec.maximumDuration)
	defer stop()
	if _, present := command.SessionToken(); present {
		if p.session == nil {
			return bad()
		}
		original, e := p.codec.authenticateSession(bounded, p.session.keys, command, plan)
		if e != nil || p.sessionAuthority(original, spec.Binding, authority) != nil {
			return bad()
		}
	} else if _, err = p.codec.authenticatePreAuth(bounded, p.preauth, command, plan); err != nil {
		return bad()
	}
	if _, err := p.executionAuthority(spec, authority); err != nil {
		return bad()
	}
	return a, authority, nil
}

// RecordOTPAttemptDenial runs only inside the exact registered owner's live
// denial callback. Replay has already been resolved by the coordinator. Current
// primary authority and original flow/cookie precede ordered shared lockouts
// and challenge locking. One new wrong-code/expiry proposal is persisted with
// any exhaustion lockout; coordinator owns required audits, receipt and commit.
// An attempt inside an active lockout or on a terminal (exhausted, expired,
// finalized or released) challenge returns Denied with nothing persisted or
// charged, so the coordinator journals a definite denial. Correct codes and
// stale or changed challenges return Unchanged and roll back all provisional
// SQL. No code is logged, stored or compared twice.
// Caller cancellation and bounded Work errors abort; no local retry occurs.
func (p *Contributor) RecordOTPAttemptDenial(ctx context.Context, w kernel.OTPAttemptWork) (kernel.OTPAttemptDisposition, error) {
	return p.recordCountedAttempt(ctx, w, false)
}

// RecordOTPMeteredCheck runs only within the coordinator's explicit check phase.
// It charges both check and total budgets for each new admitted comparison and
// proposes durable checked/denied history. It neither reserves OTP nor changes
// pre-auth/session state. The coordinator owns audit, replay and the sole commit.
func (p *Contributor) RecordOTPMeteredCheck(ctx context.Context, w kernel.OTPAttemptWork) (kernel.OTPAttemptDisposition, error) {
	return p.recordCountedAttempt(ctx, w, true)
}

func (p *Contributor) recordCountedAttempt(ctx context.Context, w kernel.OTPAttemptWork, metered bool) (kernel.OTPAttemptDisposition, error) {
	if ctx == nil || p == nil {
		return 0, ErrInvalidCommand
	}
	b, err := w.Binding(p)
	if err != nil {
		return 0, err
	}
	if metered && b.Plan.Mode != kernel.OTPCheck || !metered && b.Plan.Mode != kernel.OTPConsume {
		return 0, ErrInvalidCommand
	}
	command, err := w.NativeCommand(p)
	if err != nil {
		return 0, err
	}
	a, authority, err := p.executionOriginal(ctx, command, b.Plan)
	if err != nil {
		return 0, err
	}
	spec, _ := p.attemptSpec(command)
	authority, err = p.executionAuthority(spec, authority)
	if err != nil {
		return 0, err
	}
	user, factorVersion, phoneMFA, signinDenied, err := p.countedSigninFactors(ctx, command, b.Plan)
	if err != nil {
		return 0, err
	}
	if err = w.RequireActiveDirectoryAuthority(ctx, p, authority.Directory); err != nil {
		return 0, err
	}
	if b.Command.UserID != "" {
		expected := kernel.UserAuthorityAdmission{UserAuthorityVersion: authority.UserAuthorityVersion, IdentifierAuthorityVersion: authority.IdentifierAuthorityVersion, CredentialAuthorityVersion: authority.CredentialAuthorityVersion}
		if err = w.RequireActiveUserAuthority(ctx, p, expected); err != nil {
			return 0, err
		}
		if authority.Credential != (identity.CredentialRef{}) {
			if _, err = w.RequireActiveCredential(ctx, p, kernel.CredentialAdmission{Credential: authority.Credential, UserAuthorityVersion: expected.UserAuthorityVersion, IdentifierAuthorityVersion: expected.IdentifierAuthorityVersion, CredentialAuthorityVersion: expected.CredentialAuthorityVersion}); err != nil {
				return 0, err
			}
		}
		if err = w.RequireActiveUserAuthorization(ctx, p, authority.UserAuthorization); err != nil {
			return 0, err
		}
	}
	flow, err := p.executionFlow(ctx, command, b.Plan)
	if err != nil {
		return 0, err
	}
	if phoneMFA {
		if err := mfapg.RequirePhoneOTPMFAAttemptFactors(ctx, w, p, user, factorVersion); err != nil {
			return 0, err
		}
	} else if factorVersion != 0 {
		// A definite refusal of the frozen known-empty generation, because the
		// user enrolled a factor or the generation changed or vanished, is
		// charged as a denial like a wrong code. Other errors still abort.
		if err := mfapg.RequireOTPSigninAttemptFactors(ctx, w, p, user, factorVersion); err != nil {
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) {
				return 0, err
			}
			signinDenied = true
		}
	}
	if err = requireNativeFlow(ctx, w, p, flow, nil); err != nil {
		return 0, err
	}
	// Only this live callback may inspect the actual MFA cryptographic result.
	// It runs before shared lockouts/challenge acquisition, never persists a
	// success flag, and cannot turn the counted comparison into consuming proof.
	var factorDenied bool
	if p.phoneRecovery != nil {
		s, err := p.phoneRecoveryCurrent(command, b.Plan, nil)
		if err != nil {
			return 0, err
		}
		classification, err := mfapg.VerifyPhoneRecoveryTOTPAttempt(ctx, w, p, s.counted)
		if err != nil {
			return 0, err
		}
		accepted, err := classification.Accepted(ctx, w, p)
		if err != nil {
			return 0, err
		}
		factorDenied = !accepted
	}
	bindings, _ := a.Bindings()
	continuation, _ := bindings.Continuation.Bindings()
	query := func(ctx context.Context, sql string, args ...any) (challengeRows, error) {
		return w.Query(ctx, sql, args...)
	}
	locked, _, err := p.lockout.loadLockouts(ctx, query, p.schema, continuation.Scope)
	if errors.As(err, new(lockedOutError)) {
		// A locked-out scope cannot verify or check any code: the attempt is
		// a definite denial with nothing charged, journaled like a wrong code.
		return kernel.OTPAttemptDenied, nil
	}
	if err != nil {
		return 0, err
	}
	row, err := p.codec.loadChallenge(ctx, query, p.schema, a, b.Plan.DigestKeyVersion)
	if err != nil {
		return 0, err
	}
	// Re-sample after the challenge lock: its wait cannot reuse earlier validity.
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return 0, err
	}
	// Locks preserve row identity and epochs, not time. Recheck the optional
	// credential through its existing owner after downstream waits. Its rows
	// are already share-locked by this transaction, so this acquires no new
	// earlier-order resource and cannot adopt a replacement credential.
	if authority.Credential != (identity.CredentialRef{}) {
		now, err = w.RequireActiveCredential(ctx, p, kernel.CredentialAdmission{Credential: authority.Credential, UserAuthorityVersion: authority.UserAuthorityVersion, IdentifierAuthorityVersion: authority.IdentifierAuthorityVersion, CredentialAuthorityVersion: authority.CredentialAuthorityVersion})
		if err != nil {
			return 0, err
		}
	}
	if p.flowTime(flow, now) != nil {
		return 0, ErrInvalidCommand
	}
	if p.phoneRecovery != nil {
		// The factor was actually compared before downstream exclusions. Its
		// original recovery deadline may elapse while waiting for them; that
		// must abort metering, not turn a prior comparison into renewed scope.
		s, err := p.phoneRecoveryCurrent(command, b.Plan, nil)
		if err != nil || !now.Before(s.preparation.ValidUntil) {
			return 0, ErrInvalidCommand
		}
	}
	var d otp.AttemptDecision
	switch {
	case factorDenied:
		d, err = p.codec.verifier.EvaluatePhoneRecoveryDenial(row.challenge, a, now)
	case signinDenied:
		d, err = p.codec.verifier.EvaluateSigninDenial(row.challenge, a, now)
	default:
		d, err = p.codec.verifier.EvaluateAttempt(row.challenge, a, now)
	}
	if err != nil {
		return 0, ErrInvalidCommand
	}
	snapshot, _ := row.challenge.Bindings()
	if d.Outcome == otp.AttemptDenied && d.Version == snapshot.Version && (snapshot.State != otp.ChallengeIssued || metered && checksSpent(snapshot)) {
		// A challenge that is already exhausted, expired or terminal can
		// never verify, and one whose check allowance is spent can never be
		// checked: the attempt is a definite denial with nothing left to
		// charge, journaled like a wrong code, never a reservation retry.
		return kernel.OTPAttemptDenied, nil
	}
	if d.Outcome == otp.AttemptReserved || !metered && d.Outcome == otp.AttemptChecked || d.Version == snapshot.Version {
		return kernel.OTPAttemptUnchanged, nil
	}
	if err = persistCount(ctx, w.Exec, row, d, now); err != nil {
		return 0, err
	}
	if d.LockoutAfter != 0 {
		if err = extendLockouts(ctx, w.Exec, locked, now, d.LockoutAfter); err != nil {
			return 0, err
		}
	}
	if d.Outcome == otp.AttemptChecked {
		return kernel.OTPAttemptChecked, nil
	}
	return kernel.OTPAttemptDenied, nil
}

// RecoverParticipant authenticates retained code/cookie-free original custody
// and exact reserved primary predecessors. Noncommit is evidence for the sole
// coordinator, not permission to release independently or compare again.
// Missing or divergent evidence remains unknown; expiry is not rollback proof.
// Dedicated denial recovery uses its atomic terminal receipt. Invalid/returned
// handles and cancellation deny.
func (p *Contributor) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || ctx == nil {
		return kernel.RecoveryUnknown, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if _, err := w.Scope(); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if _, registration, _, err := w.FeatureScope(p); err == nil && p.send != nil && registration.Operation == issuanceOperation(registration.Operation.SubjectRequirement) {
		return (&issuanceContributor{store: p}).recoverIssuance(ctx, w, p)
	}
	if _, registration, _, err := w.FeatureScope(p); err == nil && p.signin != nil && registration.Operation == p.signin.operation(registration.Operation.SubjectRequirement) {
		return p.recoverSignin(ctx, w)
	}
	return p.recoverConsuming(ctx, w)
}

// checksSpent reports a challenge whose separate check allowance is disabled
// or used up: a metered check can no longer be counted against it.
func checksSpent(s otp.ChallengeSpec) bool {
	_, checks, err := s.Policy.Bindings()
	return err == nil && (!checks.Enabled || s.Checks >= checks.MaximumChecks)
}
