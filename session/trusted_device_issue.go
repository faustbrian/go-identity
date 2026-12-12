package session

import (
	"sync/atomic"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

type trustedDevicePreparationState struct {
	binding identity.CommandBinding
	record  Session
	bound   atomic.Bool
}

type trustedDeviceIssueRequestState struct {
	command identity.Command
	binding identity.CommandBinding
	record  Session
}

// NewTrustedDeviceSessionIssuerWithCSRF selects password-primary completion
// with a remembered-device check, not fresh factor authentication. Authority
// must be nil. The native executor must independently prove the original signed
// password, browser and device custody, current credential/factor authority and
// original remember/lifetime bounds, and commit all completion effects together.
// Construction grants no authority and performs no IO. Both original tokens
// remain private until one exact new acknowledged commit.
func NewTrustedDeviceSessionIssuerWithCSRF(executor IssueExecutor, c IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if c.Authority != nil || key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	s, err := newSessionIssuer(executor, c, true)
	if err != nil {
		return nil, err
	}
	s.otp, s.trustedDevice, s.csrfKey = false, true, key
	return s, nil
}

// PrepareTrustedDevice freezes the original single-factor password and separate
// historical device check before allocating bearer/synchronizer custody. Lookup
// must be zero, versions one and activity equal issuance. The exact anonymous
// use command, resolved remember policy and primary/continuation cutoff are
// retained. This is structural intent, not current authentication or a fresh
// factor. BindTrustedDevice must retain the final native browser-custody command
// before any execution; unknown outcomes must never be prepared again.
func (s *SessionIssuer) PrepareTrustedDevice(b identity.CommandBinding, spec SessionSpec, device TrustedDeviceAuthentication) (out PreparedIssuance, err error) {
	defer func() {
		if recover() != nil {
			out, err = PreparedIssuance{}, ErrIssuerUnavailable
		}
	}()
	if s == nil || !s.trustedDevice || spec.Lookup != (TokenDigest{}) || spec.Version != 1 || spec.FamilyVersion != 1 || !spec.LastActivityAt.Equal(spec.IssuedAt) {
		return out, ErrInvalidIssuance
	}
	frozen, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: trustedDeviceUseOperation()})
	if err != nil {
		return out, ErrInvalidIssuance
	}
	f, _ := frozen.Feature()
	b = f.Binding
	d, err := device.Bindings()
	if err != nil || d.CommandID != b.CommandID || b.TenantID != spec.TenantID {
		return out, ErrInvalidIssuance
	}
	spec.Lookup = TokenDigest{KeyVersion: s.config.LookupKey.state.version, Sum: [32]byte{1}}
	record, err := NewSessionWithTrustedDevice(spec, device)
	if err != nil {
		return out, err
	}
	if err := validateTrustedDeviceIssuanceAt(record, s.config.Clock.Now()); err != nil {
		return out, err
	}
	token, record, csrf, err := s.prepareTokenRecord(record)
	if err != nil {
		return out, err
	}
	return PreparedIssuance{state: &preparedIssuanceState{owner: s, token: token, csrf: csrf, trustedDevice: &trustedDevicePreparationState{binding: b, record: record}}}, nil
}

// BindTrustedDevice retains the exact cookie-only native device-use command.
// Ordinary projections, OTP/recovery submissions and session-token custody deny.
// Invalid attempts do not spend the shared once-only bind claim. Binding proves
// neither password nor device possession: the configured native executor owns
// exhaustive intent matching and all current-authority checks. Never persist or
// use this secret-bearing request for recovery; retain separate safe correlation.
func (s *SessionIssuer) BindTrustedDevice(p PreparedIssuance, command identity.Command) (PreparedIssuance, error) {
	if s == nil || !s.trustedDevice || p.state == nil || p.state.owner != s || p.state.trustedDevice == nil {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	if p.state.request.state != nil {
		return PreparedIssuance{}, ErrIssuanceAlreadyBound
	}
	f, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	_, sessionToken := command.SessionToken()
	if !ok || !cookie || code || recovery || sessionToken || f.Binding != p.state.trustedDevice.binding || f.Operation != trustedDeviceUseOperation() {
		return PreparedIssuance{}, ErrInvalidIssuance
	}
	if !p.state.trustedDevice.bound.CompareAndSwap(false, true) {
		return PreparedIssuance{}, ErrIssuanceAlreadyBound
	}
	r := IssueRequest{state: &issueRequestState{trustedDevice: &trustedDeviceIssueRequestState{command: command, binding: f.Binding, record: p.state.trustedDevice.record}}}
	return PreparedIssuance{state: &preparedIssuanceState{owner: s, request: r, token: p.state.token, csrf: p.state.csrf, trustedDevice: p.state.trustedDevice}}, nil
}

// TrustedDeviceCommand lends the exact native browser/device-use command and
// immutable session projection to the configured native executor. Zero and all
// other profiles deny. It carries original browser custody, not authentication
// or a fresh-factor proof, and must never be logged, persisted or recovered.
func (r IssueRequest) TrustedDeviceCommand() (identity.Command, Session, bool) {
	if r.state == nil || r.state.trustedDevice == nil {
		return identity.Command{}, Session{}, false
	}
	return r.state.trustedDevice.command, r.state.trustedDevice.record, true
}

func trustedDeviceUseOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

func validateTrustedDeviceIssuanceAt(record Session, now time.Time) error {
	p, err := record.Bindings()
	if err != nil {
		return ErrInvalidIssuance
	}
	d, err := record.TrustedDeviceAuthentication().Bindings()
	if err != nil || p.Authentication.Kind != AuthenticationTrustedDevice || now.Before(p.IssuedAt) || now.Before(d.CheckedAt) || !now.Before(d.ValidUntil) {
		return ErrInvalidIssuance
	}
	primary := p.Authentication.Proof
	if primary.Validate(auth.ProofUse{Tenant: string(p.TenantID), Subject: string(p.UserID), Audience: p.Audience, Purpose: PasswordMFAPrimaryPurpose, Now: now}) != nil {
		return ErrInvalidIssuance
	}
	if _, err := record.Lifetime(now); err != nil {
		return ErrInvalidIssuance
	}
	return nil
}
