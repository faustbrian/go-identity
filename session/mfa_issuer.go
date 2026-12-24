package session

import (
	"sync/atomic"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

type mfaPreparationState struct {
	binding identity.CommandBinding
	record  Session
	bound   atomic.Bool
}
type mfaIssueRequestState struct {
	command identity.Command
	binding identity.CommandBinding
	record  Session
}

// NewMFAMagicLinkSessionIssuer selects native TOTP or recovery-code completion of an original
// magic-link primary. Authority must be nil; projected metadata is not a new
// credential-issued proof. The native executor must verify original child,
// primary, browser and factor authority and commit factor replay, continuation,
// child use, session and audit/lifecycle in the same authoritative transaction.
// This constructor performs no IO or factor authentication.
func NewMFAMagicLinkSessionIssuer(executor IssueExecutor, c IssuerConfig) (*SessionIssuer, error) {
	return newMFASessionIssuer(executor, c, false)
}

// NewMFAPasswordSessionIssuer selects completion of an original committed
// password primary, not a magic-link grant or newly authenticated opaque proof.
// Authority must be nil. The native executor must fence the original signed
// password evidence and current credential, browser, child and factor, committing
// child use, factor replay, continuation completion, session and audit/lifecycle
// atomically. This constructor performs no IO or authentication.
func NewMFAPasswordSessionIssuer(executor IssueExecutor, c IssuerConfig) (*SessionIssuer, error) {
	return newMFASessionIssuer(executor, c, true)
}

// NewMFAPasswordBearerSessionIssuer is NewMFAPasswordSessionIssuer for a
// bearer-only password sign-in: completion issues neither cookie attributes
// nor synchronizer state. Cookie must be zero and Authority nil. There is no
// HTTP form of bearer completion; the native owner returns the token.
func NewMFAPasswordBearerSessionIssuer(executor IssueExecutor, c IssuerConfig) (*SessionIssuer, error) {
	if c.Authority != nil {
		return nil, ErrInvalidIssuer
	}
	s, err := newSessionIssuerWithTransport(executor, c, true, true)
	if err != nil {
		return nil, err
	}
	s.otp, s.mfa, s.mfaPassword = false, true, true
	return s, nil
}

// NewMFAPasskeySessionIssuer selects completion of an original committed UV
// passkey primary with an independent enrolled factor. Authority must be nil.
// The native executor must authenticate the original assertion, credential,
// browser, child and actual factor, committing replay/continuation/session
// effects together. Construction and structural preparation grant no authority.
func NewMFAPasskeySessionIssuer(executor IssueExecutor, c IssuerConfig) (*SessionIssuer, error) {
	s, err := newMFASessionIssuer(executor, c, false)
	if err != nil {
		return nil, err
	}
	s.mfaPasskey = true
	return s, nil
}

// NewMFAPasskeySessionIssuerWithCSRF retains the original synchronizer until
// an exact fresh acknowledged commit. Replay, recovery, ambiguity and failure
// disclose neither it nor the prepared bearer.
func NewMFAPasskeySessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := NewMFAPasskeySessionIssuer(executor, c)
	if err != nil {
		return nil, err
	}
	s.csrfKey = key
	return s, nil
}

// NewMFAVerificationSessionIssuer selects TOTP completion of a separately
// committed registration-verification primary. This is not magic-link consume
// or password comparison. The native executor must authenticate the original
// confirmation, signup/browser, child and actual factor under the sole Work.
// Email-possession metadata retains its shared storage shape and original time.
// No IO, proof creation or factor authentication occurs during construction.
func NewMFAVerificationSessionIssuer(executor IssueExecutor, c IssuerConfig) (*SessionIssuer, error) {
	s, err := newMFASessionIssuer(executor, c, false)
	if err != nil {
		return nil, err
	}
	s.mfaVerification = true
	return s, nil
}

// NewMFAVerificationSessionIssuerWithCSRF retains synchronizer custody until
// one fresh exact committed issue. Replay, denial, recovery and unknown outcomes
// disclose neither credential. Verification primary does not enable other origins.
func NewMFAVerificationSessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := NewMFAVerificationSessionIssuer(executor, c)
	if err != nil {
		return nil, err
	}
	s.csrfKey = key
	return s, nil
}

func newMFASessionIssuer(executor IssueExecutor, c IssuerConfig, passwordPrimary bool) (*SessionIssuer, error) {
	if c.Authority != nil {
		return nil, ErrInvalidIssuer
	}
	s, err := newSessionIssuer(executor, c, true)
	if err != nil {
		return nil, err
	}
	s.otp, s.mfa = false, true
	s.mfaPassword = passwordPrimary
	return s, nil
}

// NewMFAPhoneOTPSessionIssuerWithCSRF selects TOTP completion of an original
// committed phone SMS-code primary. Authority must be nil. The native executor
// must authenticate the original consuming command, browser, child and actual
// factor and commit child use, factor replay, continuation completion, session
// and audit/lifecycle atomically. Only a fresh exact committed Issue discloses
// the token or synchronizer. Construction performs no IO or authentication.
func NewMFAPhoneOTPSessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := newMFASessionIssuer(executor, c, false)
	if err != nil {
		return nil, err
	}
	s.mfaOTP, s.csrfKey = true, key
	return s, nil
}

// NewMFAPasswordSessionIssuerWithCSRF prepares original synchronizer custody
// together with password-primary completion. Only a fresh exact known committed
// Issue may reveal tokens; replay, unknown outcomes and recovery reveal none.
func NewMFAPasswordSessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := NewMFAPasswordSessionIssuer(executor, c)
	if err != nil {
		return nil, err
	}
	s.csrfKey = key
	return s, nil
}

// NewMFAMagicLinkSessionIssuerWithCSRF retains synchronizer custody in the
// exact completion transaction. Only a new exact committed Issue can disclose
// either token; replay, denial and ambiguous outcomes disclose neither.
func NewMFAMagicLinkSessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := NewMFAMagicLinkSessionIssuer(executor, c)
	if err != nil {
		return nil, err
	}
	s.csrfKey = key
	return s, nil
}

// PrepareMFAMagicLink freezes the prospective completed session before token
// allocation. It does not certify factor completion: metadata is trusted intent
// to be checked by the native owner against original durable scope. Lookup must
// be zero, Version one and activity equal issuance. Primary time, factor version,
// original remember policy and continuation expiry are never renewed. BindMFA
// must freeze the same final opaque command before any reservation/execution.
func (s *SessionIssuer) PrepareMFAMagicLink(b identity.CommandBinding, spec SessionSpec, primary MagicLinkAuthentication, metadata MFAAuthentication) (out PreparedIssuance, err error) {
	if s == nil || s.mfaPassword || s.mfaVerification || s.mfaPasskey || s.mfaOTP || s.mfaOAuth {
		return out, ErrInvalidIssuance
	}
	return s.prepareMFA(b, spec, OTPAuthentication{}, primary, metadata)
}

// PrepareMFAVerification freezes original email-possession and TOTP provenance
// only on the explicit verification-MFA issuer. Native execution must prove the
// separate verification parent; structural metadata is never authentication.
// Freshness, Remember and absolute primary/continuation deadlines cannot renew.
func (s *SessionIssuer) PrepareMFAVerification(b identity.CommandBinding, spec SessionSpec, primary MagicLinkAuthentication, metadata MFAAuthentication) (PreparedIssuance, error) {
	if s == nil || !s.mfaVerification || s.mfaPassword {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	m, err := metadata.Bindings()
	if err != nil || m.Method != "totp" {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	return s.prepareMFA(b, spec, OTPAuthentication{}, primary, metadata)
}

// PrepareMFAPassword freezes original password and factor provenance before
// allocation. It is available only on the explicit password-MFA issuer; the
// single-factor password and magic-link issuers cannot enter this profile.
// Lookup must be zero, Version one and activity equal issuance. The original
// password time/expiry and resolved remember policy cannot be renewed. BindMFA
// must retain the final opaque code/browser command before protected execution.
func (s *SessionIssuer) PrepareMFAPassword(b identity.CommandBinding, spec SessionSpec, metadata MFAAuthentication) (out PreparedIssuance, err error) {
	if s == nil || !s.mfaPassword {
		return out, ErrInvalidIssuance
	}
	return s.prepareMFA(b, spec, OTPAuthentication{}, MagicLinkAuthentication{}, metadata)
}

// PrepareMFAPhoneOTP freezes the original SMS-code primary and TOTP provenance
// before token allocation on the explicit phone-OTP MFA issuer only. Lookup
// must be zero, Version one and activity equal issuance. The original code
// admission time/deadline and remember policy are never renewed. Native
// execution must prove the retained primary and actual factor; this is intent.
func (s *SessionIssuer) PrepareMFAPhoneOTP(b identity.CommandBinding, spec SessionSpec, primary OTPAuthentication, metadata MFAAuthentication) (PreparedIssuance, error) {
	if s == nil || !s.mfaOTP {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	m, err := metadata.Bindings()
	if err != nil || m.Method != "totp" {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	return s.prepareMFA(b, spec, primary, MagicLinkAuthentication{}, metadata)
}

// PrepareMFAPasskey freezes original UV-primary and independent TOTP provenance
// before token allocation. Only the explicit passkey-MFA issuer admits it; no
// ordinary passkey/password/magic-link route is enabled. Native execution must
// prove the retained primary and actual factor; this is only prospective intent.
func (s *SessionIssuer) PrepareMFAPasskey(b identity.CommandBinding, spec SessionSpec, metadata MFAAuthentication) (PreparedIssuance, error) {
	if s == nil || !s.mfaPasskey {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	m, err := metadata.Bindings()
	if err != nil || m.Method != "totp" {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	return s.prepareMFA(b, spec, OTPAuthentication{}, MagicLinkAuthentication{}, metadata)
}

// NewMFAOAuthSessionIssuer selects completion of an original identity/oauth
// signin whose user had enrolled factors, with any factor the continuation
// supports. Authority must be nil. The native executor must authenticate the
// original signin output, browser, child and actual factor, committing replay,
// continuation and session effects together. Construction grants nothing.
func NewMFAOAuthSessionIssuer(executor IssueExecutor, c IssuerConfig) (*SessionIssuer, error) {
	s, err := newMFASessionIssuer(executor, c, false)
	if err != nil {
		return nil, err
	}
	s.mfaOAuth = true
	return s, nil
}

// NewMFAOAuthSessionIssuerWithCSRF retains the original synchronizer until an
// exact fresh acknowledged commit; replay, recovery, ambiguity and failure
// disclose neither it nor the prepared bearer.
func NewMFAOAuthSessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := NewMFAOAuthSessionIssuer(executor, c)
	if err != nil {
		return nil, err
	}
	s.csrfKey = key
	return s, nil
}

// PrepareMFAOAuth freezes original identity/oauth primary and completed
// factor provenance before token allocation, only on the explicit OAuth-MFA
// issuer. Native execution must prove the retained primary and actual factor;
// this is prospective intent.
func (s *SessionIssuer) PrepareMFAOAuth(b identity.CommandBinding, spec SessionSpec, metadata MFAAuthentication) (PreparedIssuance, error) {
	if s == nil || !s.mfaOAuth {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	return s.prepareMFA(b, spec, OTPAuthentication{}, MagicLinkAuthentication{}, metadata)
}

func (s *SessionIssuer) prepareMFA(b identity.CommandBinding, spec SessionSpec, otp OTPAuthentication, primary MagicLinkAuthentication, metadata MFAAuthentication) (out PreparedIssuance, err error) {
	defer func() {
		if recover() != nil {
			out, err = PreparedIssuance{}, ErrIssuerUnavailable
		}
	}()
	if s == nil || !s.mfa || spec.Lookup != (TokenDigest{}) || spec.Version != 1 || !spec.LastActivityAt.Equal(spec.IssuedAt) {
		return out, ErrInvalidIssuance
	}
	m, e := metadata.Bindings()
	if e != nil {
		return out, ErrInvalidIssuance
	}
	operation, ok := mfaCompletionOperationForMethod(m.Method)
	if !ok {
		return out, ErrInvalidIssuance
	}
	frozen, e := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: operation})
	if e != nil {
		return out, ErrInvalidIssuance
	}
	f, _ := frozen.Feature()
	b = f.Binding
	if m.CommandID != b.CommandID || b.TenantID != spec.TenantID {
		return out, ErrInvalidIssuance
	}
	spec.Lookup = TokenDigest{KeyVersion: s.config.LookupKey.state.version, Sum: [32]byte{1}}
	var record Session
	if s.mfaOTP {
		record, e = NewSessionWithOTPMFA(spec, otp, metadata)
	} else if s.mfaPasskey {
		record, e = NewSessionWithPasskeyMFA(spec, metadata)
	} else if s.mfaOAuth {
		record, e = NewSessionWithOAuthMFA(spec, metadata)
	} else if s.mfaPassword {
		record, e = NewSessionWithPasswordMFA(spec, metadata)
	} else {
		record, e = NewSessionWithMagicLinkMFA(spec, primary, metadata)
	}
	if e != nil {
		return out, e
	}
	if e = validateMFAIssuanceAt(record, s.config.Clock.Now()); e != nil {
		return out, e
	}
	token, record, csrf, e := s.prepareTokenRecord(record)
	if e != nil {
		return out, e
	}
	return PreparedIssuance{state: &preparedIssuanceState{owner: s, token: token, csrf: csrf, mfa: &mfaPreparationState{binding: b, record: record}}}, nil
}

// BindMFA retains the exact original method-specific opaque code/pre-auth command. Scalar
// projections cannot replace it. Copies share one atomic bind claim; invalid
// input does not spend it. Native execution must independently verify the code
// and original child and compare the exhaustive Session mapping. This binding
// grants no authentication, transaction, reservation or session permission.
func (s *SessionIssuer) BindMFA(p PreparedIssuance, command identity.Command) (PreparedIssuance, error) {
	if s == nil || !s.mfa || p.state == nil || p.state.owner != s || p.state.mfa == nil {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	if p.state.request.state != nil {
		return PreparedIssuance{}, ErrIssuanceAlreadyBound
	}
	f, ok := command.Feature()
	m, err := p.state.mfa.record.MFAAuthentication().Bindings()
	if err != nil || m.Method == "security-key" {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	operation, methodOK := mfaCompletionOperationForMethod(m.Method)
	_, code := command.OneTimeCode()
	if m.Method == "recovery-code" {
		_, code = command.RecoveryCode()
	}
	_, cookie := command.PreAuthCookie()
	_, session := command.SessionToken()
	if !ok || !methodOK || !code || !cookie || session || f.Binding != p.state.mfa.binding || f.Operation != operation {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	return s.bindMFACommand(p, command)
}

func (s *SessionIssuer) bindMFACommand(p PreparedIssuance, command identity.Command) (PreparedIssuance, error) {
	if !p.state.mfa.bound.CompareAndSwap(false, true) {
		return PreparedIssuance{}, ErrIssuanceAlreadyBound
	}
	r := IssueRequest{state: &issueRequestState{mfa: &mfaIssueRequestState{command: command, binding: p.state.mfa.binding, record: p.state.mfa.record}}}
	return PreparedIssuance{state: &preparedIssuanceState{owner: s, request: r, token: p.state.token, csrf: p.state.csrf, mfa: p.state.mfa}}, nil
}

// MFACommand lends the exact native completion command and tokenless session
// to its configured executor. It carries opaque submitted code/browser custody;
// never serialize it or use it for restart recovery. Recovery must be code-free
// and cannot regenerate, renew or disclose a credential.
func (r IssueRequest) MFACommand() (identity.Command, Session, bool) {
	if r.state == nil || r.state.mfa == nil {
		return identity.Command{}, Session{}, false
	}
	return r.state.mfa.command, r.state.mfa.record, true
}

func mfaTOTPCompletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.totp-verify", SchemaID: "mfa-totp-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

func mfaCompletionOperationForMethod(method string) (identity.FeatureOperation, bool) {
	switch method {
	case "totp":
		return mfaTOTPCompletionOperation(), true
	case "otp":
		return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-verify", SchemaID: "mfa-otp-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}, true
	case "recovery-code":
		return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.recovery-use", SchemaID: "mfa-recovery-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}, true
	case "security-key":
		return mfaSecurityKeyCompletionOperation(), true
	default:
		return identity.FeatureOperation{}, false
	}
}

func validateMFAIssuanceAt(record Session, now time.Time) error {
	p, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return ErrInvalidIssuance
	}
	spec, err := record.Bindings()
	if err != nil {
		return ErrInvalidIssuance
	}
	now, err = mfaIssuanceInstant(record, spec, p, now)
	if err != nil || now.Before(p.VerifiedAt) || !now.Before(p.ValidUntil) {
		return ErrInvalidIssuance
	}
	if spec.Authentication.Kind == AuthenticationVerified {
		primary := spec.Authentication.Proof
		purpose := PasswordMFAPrimaryPurpose
		valid := primary.Method == "password" && primary.Assurance == auth.AssuranceSingleFactor
		if primary.Method == "passkey" {
			purpose = PasskeyMFAPrimaryPurpose
			valid = primary.Assurance == auth.AssurancePhishingResistant
		}
		if primary.Method == "oauth" {
			purpose = OAuthMFAPrimaryPurpose
			valid = primary.Assurance == auth.AssuranceSingleFactor
		}
		if !valid || now.Before(spec.IssuedAt) || primary.Validate(auth.ProofUse{Tenant: string(spec.TenantID), Subject: string(spec.UserID), Purpose: purpose, Audience: spec.Audience, Now: now}) != nil {
			return ErrInvalidIssuance
		}
		life, err := record.Lifetime(now)
		if err != nil || !life.Fresh {
			return ErrInvalidIssuance
		}
		return nil
	}
	if spec.Authentication.Kind == AuthenticationOTP {
		return validateOTPIssuanceAt(record, now)
	}
	return validateMagicLinkIssuanceAt(record, now)
}

// mfaIssuanceInstant returns the instant at which an MFA completion session is
// judged when the issuer's application clock reads now. TOTP, recovery-code
// and security-key completion stamp VerifiedAt, IssuedAt and LastActivityAt on
// database time, while the primary proof inside the same record keeps the
// clock that issued it, so such a record is judged at identity.DeadlineInstant
// over all of them: a stamp up to identity.MaximumStampLead ahead of now is
// admitted and every deadline is still judged no earlier than now. Password
// plus OTP completion stamps on the application clock and is judged exactly
// at now.
func mfaIssuanceInstant(record Session, spec SessionSpec, factor MFAAuthenticationSpec, now time.Time) (time.Time, error) {
	if factor.Method == "otp" {
		return now, nil
	}
	return identity.DeadlineInstant(now, factor.VerifiedAt, spec.IssuedAt, spec.LastActivityAt, record.authenticatedAt())
}
