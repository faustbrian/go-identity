package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// MFATOTPCompletionEffect persists an original-primary session only after the
// actual native TOTP transition in this same Work. It owns no transaction,
// callback, pool or goroutine. Configuration is immutable; independent calls
// require separate serial Work handles. It is not a public MFA login service.
type MFATOTPCompletionEffect struct {
	native       Repository
	config       Config
	profile      MagicLinkAdmissionConfig
	password     *IdentifierAdmissionConfig
	verification bool
	phone        bool
	phoneOTP     bool
	passkey      *mfaPasskeySessionSelection
	oauth        *IdentifierAdmissionConfig
	lastLogin    *session.LastLoginMethodPolicy
	// lastLoginMethod is the one factor method lastLogin records: totp, otp
	// or security-key, set together with lastLogin by its constructor.
	lastLoginMethod session.LoginMethodID
}

// Format redacts correlated deployment configuration for every verb.
func (*MFATOTPCompletionEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MFATOTPCompletionEffect(redacted)"))
}

// MarshalJSON denies implicit configuration disclosure.
func (*MFATOTPCompletionEffect) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit export and map-key disclosure.
func (*MFATOTPCompletionEffect) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewMFATOTPCompletionEffect freezes the native original magic-link/TOTP
// profile without IO. Install MFAMigrationSource and MFASigninMigrationSource
// after their predecessors, with directory, authorization and MFA histories.
// Current policy, original browser/primary authentication and actual code
// verification remain mandatory native-owner responsibilities.
func NewMFATOTPCompletionEffect(c Config, p MagicLinkAdmissionConfig) (*MFATOTPCompletionEffect, error) {
	if !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !OTPAdmissionConfig(p).valid() {
		return nil, session.ErrInvalidSessionCommand
	}
	c.Schema = strings.Clone(c.Schema)
	p.GlobalAuthorityID, p.PolicyNamespace, p.Audience = strings.Clone(p.GlobalAuthorityID), strings.Clone(p.PolicyNamespace), strings.Clone(p.Audience)
	return &MFATOTPCompletionEffect{native: Repository{schema: pgx.Identifier{c.Schema}.Sanitize(), maximumDuration: c.MaximumDuration}, config: c, profile: p}, nil
}

// NewMFAVerificationTOTPCompletionEffect selects separately committed
// registration-verification provenance, not magic-link/password origin. It
// shares email-possession session storage but requires its immutable explicit
// verification-parent scope. The native owner authenticates that parent and
// original signup browser independently before this transaction can issue.
func NewMFAVerificationTOTPCompletionEffect(c Config, p MagicLinkAdmissionConfig) (*MFATOTPCompletionEffect, error) {
	e, err := NewMFATOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	e.verification = true
	return e, nil
}

// NewMFAPasswordTOTPCompletionEffect selects genuine password-primary/TOTP
// issuance. Install PasswordMFAMigrationSource after the existing session MFA
// histories. The original signed non-final password primary, child/browser
// possession and current credential must be authenticated by the native owner;
// this effect never compares passwords or substitutes metadata for factor proof.
// Configuration and transaction ownership follow NewMFATOTPCompletionEffect.
func NewMFAPasswordTOTPCompletionEffect(c Config, p IdentifierAdmissionConfig) (*MFATOTPCompletionEffect, error) {
	original, err := NewPasswordSigninEffect(c, p)
	if err != nil {
		return nil, err
	}
	profile := original.profile
	return &MFATOTPCompletionEffect{native: original.native, config: original.config, profile: MagicLinkAdmissionConfig{GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace, Audience: profile.Audience}, password: &profile}, nil
}

// NewMFAOAuthTOTPCompletionEffect selects an identity/oauth primary whose
// signin required an enrolled factor, completed with TOTP. Install the OAuth
// MFA session record expansion (OAuthMFAMigrationSource) after the existing
// session MFA histories. The native owner must authenticate the original
// signin output, browser, child and factor; this effect fences the original
// provider credential (still linked), directory, policy and factor authority
// and persists the session, never substituting metadata for factor proof.
func NewMFAOAuthTOTPCompletionEffect(c Config, p IdentifierAdmissionConfig) (*MFATOTPCompletionEffect, error) {
	if !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !p.valid() || p.AuthenticationMethod != "oauth" || p.CredentialKind != identity.CredentialProvider || p.CredentialOwner != "identity/oauth" {
		return nil, session.ErrInvalidSessionCommand
	}
	c.Schema = strings.Clone(c.Schema)
	p.GlobalAuthorityID, p.PolicyNamespace, p.Audience, p.AuthenticationMethod, p.CredentialOwner = strings.Clone(p.GlobalAuthorityID), strings.Clone(p.PolicyNamespace), strings.Clone(p.Audience), strings.Clone(p.AuthenticationMethod), strings.Clone(p.CredentialOwner)
	return &MFATOTPCompletionEffect{native: Repository{schema: pgx.Identifier{c.Schema}.Sanitize(), maximumDuration: c.MaximumDuration}, config: c, profile: MagicLinkAdmissionConfig{GlobalAuthorityID: p.GlobalAuthorityID, PolicyNamespace: p.PolicyNamespace, Audience: p.Audience}, oauth: &p}, nil
}

// NewMFAPhonePasswordTOTPCompletionEffect explicitly selects verified-phone
// password-primary plus independent TOTP. It requires the original phone browser
// purpose and verified phone recipient in the protected Work; email, username,
// SMS/recovery factors and magic-link origins cannot substitute. Original signed
// primary, current credential and recorded same-Work TOTP remain mandatory.
// Configuration, migrations and ownership follow NewMFAPasswordTOTPCompletionEffect.
func NewMFAPhonePasswordTOTPCompletionEffect(c Config, p IdentifierAdmissionConfig) (*MFATOTPCompletionEffect, error) {
	e, err := NewMFAPasswordTOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	e.phone = true
	return e, nil
}

// NewMFAPhoneOTPTOTPCompletionEffect selects an original phone SMS-code
// primary plus independent TOTP. The protected Work must read the unchanged
// identity.phone.signin browser intent and the original verified phone
// recipient; email, password, magic-link origins and SMS/recovery factors
// cannot substitute. Install the phone OTP signin session purpose and MFA
// session histories first. Ownership follows NewMFATOTPCompletionEffect.
func NewMFAPhoneOTPTOTPCompletionEffect(c Config, p MagicLinkAdmissionConfig) (*MFATOTPCompletionEffect, error) {
	e, err := NewMFATOTPCompletionEffect(c, p)
	if err != nil {
		return nil, err
	}
	e.phoneOTP = true
	return e, nil
}

// Apply persists the exact command-bound session after a recorded TOTP
// completion on this same live native handle. Projection-only factor metadata
// cannot substitute the handle. The native owner must first authenticate the
// original primary/browser/child and current MFA policy, take directory/recipient/
// authorization fences before factor locks, verify the original opaque code and
// record replay/continuation. Those fences are rechecked here before writes.
// This initial profile freezes primary authentication at original continuation
// issuance; completion cannot renew that time or Remember. No original primary
// grant or pre-auth flow is consumed again. Every error must abort; all session,
// factor, child, audit and lifecycle effects depend on the sole coordinator.
func (e *MFATOTPCompletionEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, recipient kernel.RecipientRecord, completed mfapg.LockedTOTPCompletion) (identity.FeatureReceipt, error) {
	return e.applyNativeMFA(ctx, w, owner, command, recipient, "totp", func(ctx context.Context) (mfa.ContinuationSpec, mfaRecordedFactor, identity.CommandID, error) {
		scope, factor, primary, err := mfapg.RequireRecordedTOTPCompletion(ctx, w, owner, command, completed)
		return scope, mfaRecordedFactor{FactorID: factor.FactorID, EnrollmentVersion: factor.EnrollmentVersion, FactorAuthorityVersion: factor.FactorAuthorityVersion, ScopeDigest: factor.ScopeDigest}, primary, err
	})
}

// Private common projections are returned only by method-specific native
// recorded-custody readers. They are not factor proof or a caller injection seam.
type mfaRecordedFactor struct {
	FactorID                                  string
	EnrollmentVersion, FactorAuthorityVersion uint64
	ScopeDigest                               [32]byte
	RecoverySetID                             identity.CommandID
	RecoverySetVersion                        uint64
}

func (e *MFATOTPCompletionEffect) applyNativeMFA(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, recipient kernel.RecipientRecord, method string, read func(context.Context) (mfa.ContinuationSpec, mfaRecordedFactor, identity.CommandID, error)) (identity.FeatureReceipt, error) {
	deny := func() (identity.FeatureReceipt, error) {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if ctx == nil || e == nil || e.config.MaximumDuration <= 0 {
		return deny()
	}
	if err := ctx.Err(); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	_, code := command.OneTimeCode()
	operation := mfaTOTPCompletionSessionOperation()
	if method == "recovery-code" {
		_, code = command.RecoveryCode()
		operation = mfaRecoveryCompletionSessionOperation()
	} else if method == "otp" {
		operation = mfaOTPCompletionSessionOperation()
	} else if method == "security-key" {
		// The verified WebAuthn assertion, not a submitted code, is the factor.
		code, operation = true, securityKeyCompletionSessionOperation()
	} else if method != "totp" {
		return deny()
	}
	if e.lastLogin != nil && (method != string(e.lastLoginMethod) || e.password == nil || e.verification || e.phoneOTP || e.passkey != nil || e.oauth != nil) {
		return deny()
	}
	_, browser := command.PreAuthCookie()
	if !code || !browser {
		return deny()
	}
	record, err := mfaCompletionSession(command, operation, method)
	if err != nil {
		return deny()
	}
	b, feature, transition, err := w.FeatureScope(owner)
	if err != nil || feature.Operation != operation || transition.EventType != "session.created.v1" || transition.BeforeVersion != 0 || transition.AfterVersion != 0 || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return deny()
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	scope, factor, primaryCommand, err := read(bounded)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if e.verification != (scope.VerificationCommandID != "") {
		return deny()
	}
	if !e.originSelected(scope, primaryCommand, method) {
		return deny()
	}
	s, _ := record.Bindings()
	// The SMS-code primary is selected only by its explicit effect, and that
	// effect admits no other primary or factor method.
	if e.phoneOTP != (s.Authentication.Kind == session.AuthenticationOTP) || e.phoneOTP && (method != "totp" || e.password != nil || e.verification || e.phone || e.passkey != nil) {
		return deny()
	}
	a, _ := s.Authority.Bindings()
	m, _ := record.MFAAuthentication().Bindings()
	p, _ := record.MagicLinkAuthentication().Bindings()
	remember, _ := s.Remember.Bindings()
	originalRemember, _ := scope.RememberPolicy.Bindings()
	key, keyErr := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	expectedFactor := session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: factor.FactorAuthorityVersion}}
	if keyErr != nil || s.Audience != e.profile.Audience || scope.Audience != s.Audience || scope.TenantID != s.TenantID || scope.SubjectID != identity.SubjectID(s.UserID) || string(scope.SourcePreAuthID) != b.AnonymousFlowID || m.CommandID != b.CommandID || m.PrimaryCommandID != primaryCommand || m.ContinuationID != identity.CommandID(scope.ID) || m.ContinuationScopeDigest != factor.ScopeDigest || m.ContinuationVersion != scope.Version || m.FactorID != factor.FactorID || m.EnrollmentVersion != factor.EnrollmentVersion || m.FactorAuthorityVersion != factor.FactorAuthorityVersion || !m.ValidUntil.Equal(scope.ExpiresAt) || remember != originalRemember || a.Factor != expectedFactor {
		return deny()
	}
	if m.RecoverySetID != factor.RecoverySetID || m.RecoverySetVersion != factor.RecoverySetVersion {
		return deny()
	}
	kind := identity.IdentifierEmail
	if e.phoneOTP {
		// The SMS-code primary must come from the unchanged phone signin
		// browser intent read under this same Work, not caller metadata.
		flow, err := ReadPreAuth(bounded, w, e.config, scope.TenantID, scope.SourcePreAuthID)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		original, err := flow.Bindings()
		if err != nil || original.Binding.Intent.Action != "identity.phone.signin" {
			return deny()
		}
		kind = identity.IdentifierPhone
	}
	if e.phone {
		if e.password == nil || method != "totp" && method != "security-key" || e.verification {
			return deny()
		}
		// A phone recipient alone cannot relabel an email/username primary.
		// Read the unchanged native browser intent under this same Work.
		flow, err := ReadPreAuth(bounded, w, e.config, scope.TenantID, scope.SourcePreAuthID)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		original, err := flow.Bindings()
		if err != nil || original.Binding.Intent.Action != "identity.phone.password-signin" {
			return deny()
		}
		kind = identity.IdentifierPhone
	}
	if e.passkey == nil && e.oauth == nil && (recipient.Validate() != nil || recipient.Suppressed || recipient.Query.TenantID != b.TenantID || recipient.Query.UserID != "" || recipient.Query.Kind != kind || recipient.Query.Eligibility != kernel.RecipientVerified || recipient.User.ID != s.UserID || recipient.UserAuthorityVersion != a.User.Version || recipient.IdentifierAuthorityVersion != a.Identifier.Version || recipient.CredentialAuthorityVersion != a.Credential.Version) {
		return deny()
	}
	var query kernel.DirectoryAuthorityQuery
	var policy authority.AuthorityScope
	var credential kernel.CredentialAdmission
	if e.password != nil || e.passkey != nil || e.oauth != nil {
		proof := s.Authentication.Proof
		if string(proof.ID) != string(primaryCommand) || proof.ID != scope.PrimaryProofID || !proof.IssuedAt.Equal(scope.IssuedAt) || !proof.ExpiresAt.Equal(scope.PrimaryProofExpiresAt) {
			return deny()
		}
		selected := b
		selected.UserID, selected.ActorID, selected.ActorKind = s.UserID, identity.ActorID(s.UserID), authorization.SubjectUser
		var directory kernel.DirectoryAuthorityAdmission
		var admitted kernel.CredentialAdmission
		var authorizationScope kernel.UserAuthorizationAdmission
		var admissionErr error
		if e.passkey != nil {
			directory, admitted, authorizationScope, admissionErr = passkeyMFASessionAdmission(e.passkey.profile, record, selected)
		} else if e.oauth != nil {
			directory, admitted, authorizationScope, admissionErr = oauthMFASessionAdmission(*e.oauth, record, selected)
		} else {
			directory, admitted, authorizationScope, admissionErr = passwordMFASessionAdmissionMethod(*e.password, record, selected, s.SessionID, s.Version, method)
		}
		if admissionErr != nil {
			return deny()
		}
		query, credential, policy = directory.Query, admitted, authorizationScope.Scope
	} else if e.phoneOTP {
		o, err := record.OTPAuthentication().Bindings()
		if err != nil || o.CommandID != primaryCommand || string(scope.PrimaryProofID) != string(primaryCommand) || !o.AuthenticatedAt.Equal(scope.IssuedAt) || !o.ValidUntil.Equal(scope.PrimaryProofExpiresAt) || recipient.Identifier.ID != o.IdentifierID || recipient.Identifier.Kind != identity.IdentifierPhone || o.IdentifierKind != identity.IdentifierPhone || recipient.Identifier.Version != o.IdentifierVersion || recipient.Verification.Version != o.VerificationVersion || recipient.Verification.State != identity.VerificationVerified {
			return deny()
		}
		query, policy, err = verifiedIdentifierSessionAdmissionWithFactor(OTPAdmissionConfig(e.profile), s, expectedFactor)
		if err != nil {
			return deny()
		}
	} else {
		if s.Authentication.Kind != session.AuthenticationMagicLink || p.CommandID != primaryCommand || p.CapabilityID != string(scope.PrimaryProofID) || !p.AuthenticatedAt.Equal(scope.IssuedAt) || !p.ValidUntil.Equal(scope.PrimaryProofExpiresAt) || recipient.Identifier.ID != p.IdentifierID || recipient.Identifier.Kind != identity.IdentifierEmail || recipient.Identifier.Version != p.IdentifierVersion || recipient.Verification.Version != p.VerificationVersion || recipient.Verification.State != identity.VerificationVerified {
			return deny()
		}
		query, policy, err = verifiedIdentifierSessionAdmissionWithFactor(OTPAdmissionConfig(e.profile), s, expectedFactor)
		if err != nil {
			return deny()
		}
	}
	if err := w.RequireActiveDirectoryAuthority(bounded, owner, kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if e.passkey != nil {
		if _, err := w.RequireMFAPasskeyCredential(bounded, owner, credential); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if err := e.passkey.authority.RequireMFAPasskeySession(bounded, w, owner, e.passkey.profile.RPNamespace, record); err != nil {
			return identity.FeatureReceipt{}, err
		}
	} else if e.oauth != nil {
		if _, err := w.RequireMFAOAuthCredential(bounded, owner, credential); err != nil {
			return identity.FeatureReceipt{}, err
		}
	} else {
		if err := w.RequireRecipient(bounded, owner, recipient); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if e.password != nil {
			if _, err := w.RequireRecipientCredential(bounded, owner, recipient, credential); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
	}
	if err := authority.RequireAuthority(bounded, w, policy, a.Authorization.Version, e.config.MaximumDuration); err != nil {
		if errors.Is(err, authority.ErrAuthorityDenied) {
			return identity.FeatureReceipt{}, identity.ForbiddenError{}
		}
		return identity.FeatureReceipt{}, readError(bounded, err)
	}
	if err := e.native.requireIssueFamily(bounded, w, s, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := e.requireIssueTime(bounded, w, record); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := e.native.writeIssuedSession(bounded, w, b, transition, record, s); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if e.lastLogin != nil {
		if err := recordLastLoginMethod(bounded, w, e.native.schema, *e.lastLogin, s, e.lastLoginMethod, m.VerifiedAt); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if err := RequireSession(bounded, w, e.config, record); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, _, _, err := read(bounded); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if e.password != nil {
		// Owner locks retain versions, not expiry: recheck the original enabled
		// credential after the session/family persistence path may have waited.
		if _, err := w.RequireRecipientCredential(bounded, owner, recipient, credential); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if e.passkey != nil {
		if _, err := w.RequireMFAPasskeyCredential(bounded, owner, credential); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if err := e.passkey.authority.RequireMFAPasskeySession(bounded, w, owner, e.passkey.profile.RPNamespace, record); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if e.oauth != nil {
		// Locks retain versions, not expiry or linkage: recheck after the
		// session/family persistence path may have waited.
		if _, err := w.RequireMFAOAuthCredential(bounded, owner, credential); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if err := e.requireIssueTime(bounded, w, record); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: feature.Operation}, nil
}

func (e *MFATOTPCompletionEffect) requireIssueTime(ctx context.Context, w kernel.Work, record session.Session) error {
	purpose := session.PasswordMFAPrimaryPurpose
	if e.passkey != nil {
		purpose = session.PasskeyMFAPrimaryPurpose
	}
	if e.oauth != nil {
		purpose = session.OAuthMFAPrimaryPurpose
	}
	return requireMFAPrimaryIssueTime(ctx, w, record, purpose)
}

func requireMFAIssueTime(ctx context.Context, w kernel.Work, record session.Session) error {
	return requireMFAPrimaryIssueTime(ctx, w, record, session.PasswordMFAPrimaryPurpose)
}

func requireMFAPrimaryIssueTime(ctx context.Context, w kernel.Work, record session.Session, purpose auth.Purpose) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return judgeMFAPrimaryIssueTime(record, purpose, now)
}

// judgeMFAPrimaryIssueTime judges an issued MFA session at database time now.
func judgeMFAPrimaryIssueTime(record session.Session, purpose auth.Purpose, now time.Time) error {
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	// The factor verification is stamped on database time and the primary
	// proof on the application clock. NewSession keeps VerifiedAt at or
	// before IssuedAt, so the session's own stamps already bound it.
	at, err := record.DeadlineInstant(now)
	if err != nil || !at.Before(m.ValidUntil) {
		return identity.ForbiddenError{}
	}
	s, err := record.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	if s.Authentication.Kind == session.AuthenticationVerified {
		// at is never before IssuedAt: DeadlineInstant returns the latest of
		// now and the session stamps (identity.DeadlineInstant,
		// clock_deadline.go:48-58).
		life, err := record.Lifetime(at)
		if err != nil {
			return identity.ForbiddenError{}
		}
		if !life.Fresh {
			return identity.ForbiddenError{}
		}
		if s.Authentication.Proof.Validate(auth.ProofUse{Tenant: string(s.TenantID), Subject: string(s.UserID), Purpose: purpose, Audience: s.Audience, Now: at}) != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	if s.Authentication.Kind == session.AuthenticationOTP {
		// at is never before IssuedAt or the code's AuthenticatedAt, both
		// stamps DeadlineInstant bounds it by (identity.DeadlineInstant,
		// clock_deadline.go:48-58), and it is before the code's ValidUntil:
		// the factor's ValidUntil, checked above, never outlives the code
		// (session.newSessionWithMFA, pinned by session's factor-outlives
		// row).
		if _, err := record.OTPAuthentication().Bindings(); err != nil {
			return identity.ForbiddenError{}
		}
		life, err := record.Lifetime(at)
		if err != nil {
			return identity.ForbiddenError{}
		}
		if !life.Fresh {
			return identity.ForbiddenError{}
		}
		return nil
	}
	return judgeMagicLinkIssueTime(record, now)
}

// Recover votes only from the original retained issuance tuple during this
// exact native recovery invocation. It needs no factor code, bearer or current
// live session payload and cannot execute or redeliver anything. The sole
// coordinator must reconcile this vote with all other participant outcomes.
func (e *MFATOTPCompletionEffect) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.MFACompletionContributor) (kernel.RecoveryStatus, error) {
	return e.recoverNativeMFA(ctx, w, owner, "totp")
}

func (e *MFATOTPCompletionEffect) recoverNativeMFA(ctx context.Context, w kernel.RecoveryWork, owner kernel.MFACompletionContributor, method string) (kernel.RecoveryStatus, error) {
	if ctx == nil || e == nil || e.config.MaximumDuration <= 0 {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	if err := ctx.Err(); err != nil {
		return kernel.RecoveryUnknown, err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	operation, digest := mfaTOTPCompletionSessionOperation(), mfaTOTPIssuanceDigest
	if method == "recovery-code" {
		operation, digest = mfaRecoveryCompletionSessionOperation(), mfaRecoveryIssuanceDigest
	} else if method == "otp" {
		operation, digest = mfaOTPCompletionSessionOperation(), mfaOTPIssuanceDigest
	} else if method == "security-key" {
		operation, digest = securityKeyCompletionSessionOperation(), mfaSecurityKeyIssuanceDigest
	} else if method != "totp" {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	if err != nil || feature.Operation != operation || transition.EventType != "session.created.v1" || transition.BeforeVersion != 0 || transition.AfterVersion != 0 || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	_, status, err := readNativeIssuanceIdentity(bounded, w, e.native.schema, b, transition, digest)
	return status, err
}

func mfaTOTPIssuanceDigest(binding [32]byte, user, id, family string, record []byte) [32]byte {
	return nativeIssuanceDigest("identity-session-mfa-totp-issuance-v1\x00", binding, user, id, family, record)
}

// oauthMFASessionAdmission derives the directory, OAuth provider credential
// and authorization expectations of a completed OAuth-primary MFA session:
// OAuthMFAPrimaryPurpose, the factor bound to the original signin, the exact
// factor authority generation and no passkey epoch.
func oauthMFASessionAdmission(c IdentifierAdmissionConfig, record session.Session, b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	s, err := record.Bindings()
	m, me := record.MFAAuthentication().Bindings()
	if err != nil || me != nil || c.AuthenticationMethod != "oauth" || c.CredentialKind != identity.CredentialProvider || c.CredentialOwner != "identity/oauth" || s.Authentication.Kind != session.AuthenticationVerified || s.Authentication.Proof.Method != "oauth" || s.Authentication.Proof.Purpose != session.OAuthMFAPrimaryPurpose || string(m.PrimaryCommandID) != string(s.Authentication.Proof.ID) {
		return deny()
	}
	if _, continued := record.CredentialContinuation(); continued {
		return deny()
	}
	a, err := s.Authority.Bindings()
	key, ke := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	factor := session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: m.FactorAuthorityVersion}}
	if err != nil || ke != nil || a.Factor != factor || a.Passkey.Present || a.Organization.Present {
		return deny()
	}
	return credentialSessionAdmissionBindings(c, record, b, s.SessionID, s.Version, factor, session.OptionalAuthorityBinding{}, auth.AssuranceSingleFactor)
}

// originSelected admits a continuation only to the effect selected for its
// primary origin: a passkey origin to the passkey selection (TOTP only), and
// an OAuth origin to the OAuth selection, which completes nothing else.
func (e *MFATOTPCompletionEffect) originSelected(scope mfa.ContinuationSpec, primary identity.CommandID, method string) bool {
	if e.passkey == nil && scope.PasskeyCommandID != "" || e.passkey != nil && (method != "totp" || scope.PasskeyCommandID != primary || scope.VerificationCommandID != "") {
		return false
	}
	if (e.oauth != nil) != (scope.OAuthCommandID != "") {
		return false
	}
	return e.oauth == nil || scope.OAuthCommandID == primary && scope.PasskeyCommandID == "" && scope.VerificationCommandID == "" && e.password == nil && e.passkey == nil && !e.phone && !e.phoneOTP && !e.verification
}

// Check repeats the OAuth MFA selection's fences at commit, after the
// coordinator provisionally finalized the child: the directory, the original
// provider credential (enabled, current epochs, still linked and unexpired at
// database time), policy, the written session and the issue time. Only the
// OAuth selection has this check; return every error to abort the commit.
func (e *MFATOTPCompletionEffect) Check(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command) error {
	if ctx == nil || e == nil || e.oauth == nil {
		return session.ErrInvalidSessionCommand
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	if err != nil || !ok || spec.Binding != b || spec.Operation != feature.Operation || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || transition != (kernel.LifecyclePlan{EventType: "session.created.v1"}) {
		return session.ErrInvalidSessionCommand
	}
	method := ""
	switch feature.Operation {
	case mfaTOTPCompletionSessionOperation():
		method = "totp"
	case mfaOTPCompletionSessionOperation():
		method = "otp"
	case mfaRecoveryCompletionSessionOperation():
		method = "recovery-code"
	case securityKeyCompletionSessionOperation():
		method = "security-key"
	default:
		return session.ErrInvalidSessionCommand
	}
	record, err := mfaCompletionSession(command, feature.Operation, method)
	if err != nil {
		return err
	}
	s, _ := record.Bindings()
	selected := b
	selected.UserID, selected.ActorID, selected.ActorKind = s.UserID, identity.ActorID(s.UserID), authorization.SubjectUser
	directory, credential, policy, err := oauthMFASessionAdmission(*e.oauth, record, selected)
	if err != nil {
		return err
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	if err := w.RequireActiveDirectoryAuthority(bounded, owner, directory); err != nil {
		return err
	}
	if _, err := w.RequireMFAOAuthCredential(bounded, owner, credential); err != nil {
		return err
	}
	if err := authority.RequireAuthority(bounded, w, policy.Scope, policy.Version, e.config.MaximumDuration); err != nil {
		if errors.Is(err, authority.ErrAuthorityDenied) {
			return identity.ForbiddenError{}
		}
		return readError(bounded, err)
	}
	if err := RequireSession(bounded, w, e.config, record); err != nil {
		return err
	}
	return e.requireIssueTime(bounded, w, record)
}
