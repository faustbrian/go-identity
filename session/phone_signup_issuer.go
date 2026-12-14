package session

import identity "github.com/faustbrian/go-identity"

// NewPhoneSignupSessionIssuer selects only signup-on-verification through the
// original identity.phone.verify command. Authority must be nil. The configured
// native executor must consume the exact OTP and single-use pre-auth, create the
// account and verified phone, and persist the complete session in one Work.
// Prospective metadata is not proof of any of those effects. Configuration and
// borrowed dependencies retain NewOTPSessionIssuer's bounds and lifetime rules.
func NewPhoneSignupSessionIssuer(executor IssueExecutor, config IssuerConfig) (*SessionIssuer, error) {
	issuer, err := NewOTPSessionIssuer(executor, config)
	if err != nil {
		return nil, err
	}
	issuer.phoneSignup = true
	return issuer, nil
}

// NewPhoneSignupSessionIssuerWithCSRF preserves original synchronizer custody
// until the exact new signup/session commit. Replay, unknown and recovery cannot
// release either credential; the native owner must retain the full CSRF state.
func NewPhoneSignupSessionIssuerWithCSRF(executor IssueExecutor, config IssuerConfig, key CSRFKey) (*SessionIssuer, error) {
	if key.key.state == nil {
		return nil, ErrInvalidIssuer
	}
	issuer, err := NewPhoneSignupSessionIssuer(executor, config)
	if err != nil {
		return nil, err
	}
	issuer.csrfKey = key
	return issuer, nil
}

func phoneSignupOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.verify", SchemaID: "identity.phone.verify.signup.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// PreparePhoneSignup freezes the prospective initial session for the original
// anonymous signup verification. Its new user is separate from the anonymous
// command scope. Initial account, phone, verification and policy epochs must be
// one. Remember and observed deployment epochs are retained, never upgraded.
// No account, authentication, OTP reservation or session is created here. Map
// the complete Session into the native intent before BindPhoneSignup once.
func (s *SessionIssuer) PreparePhoneSignup(binding identity.CommandBinding, spec SessionSpec, metadata OTPAuthentication) (PreparedIssuance, error) {
	return s.prepareOTP(binding, spec, metadata, true)
}

// BindPhoneSignup seals the original code/pre-auth command for consuming native
// execution. It accepts neither ordinary verification nor signin. Copies share
// the existing once-only bind/issue claims. The executor must match the complete
// original prepared session and real account creation before returning commit.
func (s *SessionIssuer) BindPhoneSignup(prepared PreparedIssuance, command identity.Command) (PreparedIssuance, error) {
	return s.bindOTP(prepared, command, true)
}

// PhoneSignupCommand lends original signup verification custody and its exact
// prospective session to the configured native executor. It is not a checked
// proof, signin command or recovery input. The executor must establish actual
// OTP consumption, account creation and current admission in the owning Work.
func (r IssueRequest) PhoneSignupCommand() (identity.Command, Session, bool) {
	if r.state == nil || r.state.otp == nil || !r.state.otp.signup {
		return identity.Command{}, Session{}, false
	}
	return r.state.otp.command, r.state.otp.record, true
}

func validatePhoneSignupRecord(record Session) error {
	spec, err := record.Bindings()
	if err != nil {
		return ErrInvalidIssuance
	}
	metadata, err := record.OTPAuthentication().Bindings()
	vector, authorityErr := spec.Authority.Bindings()
	if err != nil || authorityErr != nil || spec.Version != 1 || spec.FamilyVersion != 1 || metadata.IdentifierKind != identity.IdentifierPhone || metadata.IdentifierVersion != 1 || metadata.VerificationVersion != 1 || vector.User.Version != 1 || vector.Identifier.Version != 1 || vector.Credential.Version != 1 || vector.Authorization.Version != 1 {
		return ErrInvalidIssuance
	}
	return nil
}
