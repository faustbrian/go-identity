package postgres

import (
	"context"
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

// TrustedDevicePasswordPrimary is the real password owner's protected admission
// seam. It must authenticate the exact original signed comparison record and
// continuation digest, preserve original proof/credential/authority, fence the
// current credential and enforce its configured signin policy. A device is not
// a fresh factor. Calls are synchronous in this Work, before and after writes;
// implementations must perform bounded owned database reads, never network IO.
// The issuing-primary check reads only the Password owner's signed history,
// using the command supplied by authenticated native device custody.
type TrustedDevicePasswordPrimary interface {
	RequireTrustedDevicePasswordPrimary(context.Context, kernel.Work, kernel.MFACompletionContributor, identity.Command, mfa.ContinuationSpec, session.Session, kernel.RecipientRecord) error
	RequireTrustedDeviceIssuingPasswordPrimary(context.Context, kernel.Work, kernel.MFACompletionContributor, identity.Command, mfapg.LockedTrustedDeviceCompletion, session.Session) error
}

// TrustedDeviceCompletionEffect owns only the actual replacement session.
// Password, device, risk, continuation and capability owners retain their real
// authority. It owns no pool, transaction, goroutine or alternate journal.
type TrustedDeviceCompletionEffect struct {
	native                    Repository
	config                    Config
	profile                   IdentifierAdmissionConfig
	primary                   TrustedDevicePasswordPrimary
	devices                   *mfapg.TrustedDeviceCompletion
	cookieKeys                map[uint32]session.DigestKey
	phoneNormalizationProfile string
	phoneNormalizationVersion uint32
	// lastLogin optionally records the sign-in's primary method for the
	// issued session; nil records nothing.
	lastLogin *session.LastLoginMethodPolicy
}

// TrustedDevicePhonePasswordAdmissionConfig selects the exact persisted phone
// comparison used by the native password owner. Both normalization fields are
// mandatory; byte-equal identifiers under an absent or different profile deny.
// This trusted startup configuration cannot select another action or factor.
type TrustedDevicePhonePasswordAdmissionConfig struct {
	Profile              IdentifierAdmissionConfig
	NormalizationProfile string
	NormalizationVersion uint32
}

func (TrustedDevicePhonePasswordAdmissionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.TrustedDevicePhonePasswordAdmissionConfig(redacted)"))
}
func (TrustedDevicePhonePasswordAdmissionConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDevicePhonePasswordAdmissionConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// TrustedDeviceCompletionReceipt is serial same-Work completion custody, not
// durable history or an authentication proof. The native feature owner must
// call Check in CheckFeatureCommit after required audit/outbox effects. Copies
// share the original successor's one-release custody; recovery reveals nothing.
type TrustedDeviceCompletionReceipt struct {
	state *trustedDeviceCompletionReceipt
}

type trustedDeviceCompletionReceipt struct {
	effect    *TrustedDeviceCompletionEffect
	work      kernel.Work
	owner     kernel.MFACompletionContributor
	command   identity.Command
	scope     mfa.ContinuationSpec
	record    session.Session
	recipient kernel.RecipientRecord
	locked    mfapg.LockedTrustedDeviceCompletion
	device    mfapg.TrustedDeviceIssueReceipt
}

// Check repeats current primary, original browser, device and risk admission in
// this exact protected native callback, including the final commit callback.
func (r TrustedDeviceCompletionReceipt) Check(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command) error {
	s := r.state
	if ctx == nil || s == nil || s.work != w || s.owner != owner || s.command != command {
		return session.ErrInvalidSessionCommand
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	if err := s.effect.requireCurrent(ctx, w, owner, command, s.scope, s.record, s.recipient); err != nil {
		return err
	}
	if err := s.effect.primary.RequireTrustedDeviceIssuingPasswordPrimary(ctx, w, owner, command, s.locked, s.record); err != nil {
		return err
	}
	return mfapg.RequireRecordedTrustedDeviceCompletion(ctx, w, owner, command, s.locked)
}

// Release transfers only a due original successor after an exact known commit.
// Young uses, unknown outcomes, terminal retries and recovered history return
// no credential. This method never generates, reconstructs or renews a token.
func (r TrustedDeviceCompletionReceipt) Release(result identity.CommandResult) (mfa.TrustedDevice, session.Token, error) {
	if r.state == nil {
		return mfa.TrustedDevice{}, session.Token{}, identity.ForbiddenError{}
	}
	return r.state.device.Release(result)
}

// HasSuccessor distinguishes a provisional due rotation from an ordinary young
// use. It proves no commit and never authorizes delivery; only Release does so.
func (r TrustedDeviceCompletionReceipt) HasSuccessor() bool {
	return r.state != nil && r.state.device != (mfapg.TrustedDeviceIssueReceipt{})
}

// NewTrustedDeviceCompletionEffect selects genuine password-continuation device
// reuse, explicitly separate from fresh TOTP/OTP/recovery. The password owner,
// device owner and original browser key ring are mandatory. Install the selected
// device-use, session record and issuance histories before enabling this profile.
// Configuration is copied without IO and calls require independent serial Work.
func NewTrustedDeviceCompletionEffect(c Config, p IdentifierAdmissionConfig, primary TrustedDevicePasswordPrimary, devices *mfapg.TrustedDeviceCompletion, cookieKeys map[uint32]session.DigestKey) (*TrustedDeviceCompletionEffect, error) {
	if !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !p.valid() || p.AuthenticationMethod != "password" || p.CredentialKind != identity.CredentialPassword || p.CredentialOwner != "identity/password" || nilSessionHandle(primary) || devices == nil || len(cookieKeys) == 0 || len(cookieKeys) > 16 {
		return nil, session.ErrInvalidSessionCommand
	}
	keys := make(map[uint32]session.DigestKey, len(cookieKeys))
	for version, key := range cookieKeys {
		if version == 0 || key == (session.DigestKey{}) {
			return nil, session.ErrInvalidSessionCommand
		}
		keys[version] = key
	}
	c.Schema = strings.Clone(c.Schema)
	p.GlobalAuthorityID, p.PolicyNamespace, p.Audience = strings.Clone(p.GlobalAuthorityID), strings.Clone(p.PolicyNamespace), strings.Clone(p.Audience)
	return &TrustedDeviceCompletionEffect{native: Repository{schema: pgx.Identifier{c.Schema}.Sanitize(), maximumDuration: c.MaximumDuration}, config: c, profile: p, primary: primary, devices: devices, cookieKeys: keys}, nil
}

// NewTrustedDevicePhonePasswordCompletionEffect separately selects genuine
// verified-phone/password continuation completion using an already issued
// remembered device. Normalization must name the configured native phone
// policy's persisted profile. The native password owner must authenticate the original
// signed phone primary and its identifier-bound browser. Email, username and
// fresh-factor profiles cannot substitute. Ownership and atomic completion
// requirements are unchanged from NewTrustedDeviceCompletionEffect.
func NewTrustedDevicePhonePasswordCompletionEffect(c Config, p TrustedDevicePhonePasswordAdmissionConfig, primary TrustedDevicePasswordPrimary, devices *mfapg.TrustedDeviceCompletion, cookieKeys map[uint32]session.DigestKey) (*TrustedDeviceCompletionEffect, error) {
	query := kernel.RecipientQuery{TenantID: "tenant", Kind: identity.IdentifierPhone, CanonicalValue: "phone", Eligibility: kernel.RecipientVerified, NormalizationProfile: p.NormalizationProfile, NormalizationVersion: p.NormalizationVersion}
	if p.NormalizationProfile == "" || query.Validate() != nil {
		return nil, session.ErrInvalidSessionCommand
	}
	e, err := NewTrustedDeviceCompletionEffect(c, p.Profile, primary, devices, cookieKeys)
	if err != nil {
		return nil, err
	}
	e.phoneNormalizationProfile = strings.Clone(p.NormalizationProfile)
	e.phoneNormalizationVersion = p.NormalizationVersion
	return e, nil
}

// NewTrustedDeviceCompletionEffectWithLastLoginMethod is
// NewTrustedDeviceCompletionEffect that also records the durable last-login
// method of each remembered-device sign-in: the primary method of its
// original pre-auth intent, "password" for email/password and "username" for
// username/password sign-in, never a factor. A method the policy does not
// allow records nothing. Consent stays required; the policy must be active.
func NewTrustedDeviceCompletionEffectWithLastLoginMethod(c Config, p IdentifierAdmissionConfig, primary TrustedDevicePasswordPrimary, devices *mfapg.TrustedDeviceCompletion, cookieKeys map[uint32]session.DigestKey, policy session.LastLoginMethodPolicy) (*TrustedDeviceCompletionEffect, error) {
	if !policy.Allows("password") && !policy.Allows("username") {
		return nil, session.ErrInvalidSessionCommand
	}
	e, err := NewTrustedDeviceCompletionEffect(c, p, primary, devices, cookieKeys)
	if err != nil {
		return nil, err
	}
	e.lastLogin = &policy
	return e, nil
}

// NewTrustedDevicePhonePasswordCompletionEffectWithLastLoginMethod is
// NewTrustedDevicePhonePasswordCompletionEffect that also records
// "phone-password" for each remembered-device sign-in; the policy must allow
// it.
func NewTrustedDevicePhonePasswordCompletionEffectWithLastLoginMethod(c Config, p TrustedDevicePhonePasswordAdmissionConfig, primary TrustedDevicePasswordPrimary, devices *mfapg.TrustedDeviceCompletion, cookieKeys map[uint32]session.DigestKey, policy session.LastLoginMethodPolicy) (*TrustedDeviceCompletionEffect, error) {
	if !policy.Allows("phone-password") {
		return nil, session.ErrInvalidSessionCommand
	}
	e, err := NewTrustedDevicePhonePasswordCompletionEffect(c, p, primary, devices, cookieKeys)
	if err != nil {
		return nil, err
	}
	e.lastLogin = &policy
	return e, nil
}

// trustedDeviceLoginMethod is the durable last-login method of a remembered-
// device sign-in: its original primary, never the skipped factor.
func trustedDeviceLoginMethod(action string) (session.LoginMethodID, bool) {
	switch action {
	case "identity.password.signin":
		return "password", true
	case "identity.username.signin":
		return "username", true
	case "identity.phone.password-signin":
		return "phone-password", true
	default:
		return "", false
	}
}

// recordLastLoginMethod records the issued session's primary method when
// selected and allowed, reading the exact original pre-auth intent.
func (e *TrustedDeviceCompletionEffect) recordLastLoginMethod(ctx context.Context, w kernel.Work, scope mfa.ContinuationSpec, s session.SessionSpec) error {
	if e.lastLogin == nil {
		return nil
	}
	flow, err := ReadPreAuth(ctx, w, e.config, scope.TenantID, scope.SourcePreAuthID)
	if err != nil {
		return err
	}
	f, _ := flow.Bindings()
	method, ok := trustedDeviceLoginMethod(f.Binding.Intent.Action)
	if !ok {
		return identity.ForbiddenError{}
	}
	if !e.lastLogin.Allows(method) {
		return nil
	}
	return recordLastLoginMethod(ctx, w, e.native.schema, *e.lastLogin, s, method, s.Authentication.Proof.IssuedAt)
}

func (e *TrustedDeviceCompletionEffect) requirePrimaryProfile(intent session.PreAuthIntent, recipient kernel.RecipientQuery) error {
	if e.phoneNormalizationProfile != "" {
		if intent.Action != "identity.phone.password-signin" || intent.IdentifierBinding == ([32]byte{}) || recipient.Kind != identity.IdentifierPhone || recipient.Eligibility != kernel.RecipientVerified || recipient.NormalizationProfile != e.phoneNormalizationProfile || recipient.NormalizationVersion != e.phoneNormalizationVersion {
			return identity.ForbiddenError{}
		}
		return nil
	}
	if intent.Action != "identity.password.signin" && intent.Action != "identity.username.signin" || recipient.Kind != identity.IdentifierEmail || recipient.Eligibility != kernel.RecipientVerified {
		return identity.ForbiddenError{}
	}
	return nil
}

// Apply admits the unchanged password/browser continuation, authenticates the
// actual device and current risk, and issues only the command-bound session.
// Device use records historical provenance and never creates fresh MFA. If
// rotation is due, its predecessor claim and single successor share this Work.
// Every error must abort; reveal any successor only after exact known commit.
func (e *TrustedDeviceCompletionEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, recipient kernel.RecipientRecord, original mfa.PartialAuthContinuation, input mfapg.TrustedDeviceCompletionInput) (identity.FeatureReceipt, TrustedDeviceCompletionReceipt, error) {
	deny := func(err error) (identity.FeatureReceipt, TrustedDeviceCompletionReceipt, error) {
		return identity.FeatureReceipt{}, TrustedDeviceCompletionReceipt{}, err
	}
	if ctx == nil || e == nil || e.primary == nil || e.devices == nil {
		return deny(session.ErrInvalidSessionCommand)
	}
	if err := ctx.Err(); err != nil {
		return deny(err)
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return deny(err)
	}
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if code || recovery {
		return deny(session.ErrInvalidSessionCommand)
	}
	b, feature, transition, err := w.FeatureScope(owner)
	if err != nil || feature.Operation != trustedDeviceCompletionSessionOperation() || owner.Descriptor() != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || transition != (kernel.LifecyclePlan{EventType: "session.created.v1"}) {
		return deny(session.ErrInvalidSessionCommand)
	}
	record, err := TrustedDeviceCompletionSession(command)
	if err != nil {
		return deny(err)
	}
	scope, err := original.Bindings()
	_, completion, ce := w.MFACompletionConsumption(owner)
	digest, de := original.ScopeDigest()
	if err != nil || ce != nil || de != nil || completion.ID != identity.CommandID(scope.ID) || completion.UserID != identity.UserID(scope.SubjectID) || completion.ScopeDigest != digest || completion.ContinuationVersion != scope.Version || completion.PolicyVersion != scope.PolicyVersion || completion.FactorVersion != scope.FactorVersion || scope.TenantID != b.TenantID || string(scope.SourcePreAuthID) != b.AnonymousFlowID || scope.VerificationCommandID != "" || scope.PasskeyCommandID != "" || scope.OAuthCommandID != "" {
		return deny(identity.ForbiddenError{})
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	if err := e.requireCurrent(bounded, w, owner, command, scope, record, recipient); err != nil {
		return deny(err)
	}
	locked, err := e.devices.Lock(bounded, w, owner, command, input, record)
	if err != nil {
		return deny(err)
	}
	if err := e.primary.RequireTrustedDeviceIssuingPasswordPrimary(bounded, w, owner, command, locked, record); err != nil {
		return deny(err)
	}
	s, _ := record.Bindings()
	if err := e.native.requireIssueFamily(bounded, w, s, false); err != nil {
		return deny(err)
	}
	if err := e.native.writeIssuedSession(bounded, w, b, transition, record, s); err != nil {
		return deny(err)
	}
	if err := e.recordLastLoginMethod(bounded, w, scope, s); err != nil {
		return deny(err)
	}
	if err := RequireSession(bounded, w, e.config, record); err != nil {
		return deny(err)
	}
	device, err := mfapg.RecordTrustedDeviceCompletion(bounded, w, owner, command, locked)
	if err != nil {
		return deny(err)
	}
	if err := e.requireCurrent(bounded, w, owner, command, scope, record, recipient); err != nil {
		return deny(err)
	}
	if err := e.primary.RequireTrustedDeviceIssuingPasswordPrimary(bounded, w, owner, command, locked, record); err != nil {
		return deny(err)
	}
	if err := mfapg.RequireRecordedTrustedDeviceCompletion(bounded, w, owner, command, locked); err != nil {
		return deny(err)
	}
	return identity.FeatureReceipt{Operation: feature.Operation}, TrustedDeviceCompletionReceipt{state: &trustedDeviceCompletionReceipt{effect: e, work: w, owner: owner, command: command, scope: scope, record: record, recipient: recipient, locked: locked, device: device}}, nil
}

func (e *TrustedDeviceCompletionEffect) requireCurrent(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, scope mfa.ContinuationSpec, record session.Session, recipient kernel.RecipientRecord) error {
	s, _ := record.Bindings()
	d, _ := record.TrustedDeviceAuthentication().Bindings()
	a, _ := s.Authority.Bindings()
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !trustedDeviceIssueTimeValid(record, session.PasswordMFAPrimaryPurpose, d.ValidUntil, scope.ExpiresAt, now) {
		return identity.ForbiddenError{}
	}
	flow, err := ReadPreAuth(ctx, w, e.config, scope.TenantID, scope.SourcePreAuthID)
	if err != nil {
		return err
	}
	f, _ := flow.Bindings()
	cookie, ok := command.PreAuthCookie()
	if !ok || e.requirePrimaryProfile(f.Binding.Intent, recipient.Query) != nil || f.Binding.Intent.Origin != scope.Origin {
		return identity.ForbiddenError{}
	}
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		return identity.ForbiddenError{}
	}
	lookup, err := token.PreAuthDigest(e.cookieKeys[f.Cookie.KeyVersion], f.Binding)
	if err != nil || !preAuthCheckAcrossClocks(flow, f.Binding, lookup, now) {
		return identity.ForbiddenError{}
	}
	if err := RequireMFAConsumedPreAuth(ctx, w, owner, command, e.config, flow, identity.CommandID(scope.PrimaryProofID)); err != nil {
		return err
	}
	selected := identity.CommandBinding{TenantID: s.TenantID, UserID: s.UserID, ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser}
	directory, credential, policy, err := trustedDevicePasswordSessionAdmission(e.profile, record, selected)
	if err != nil || recipient.Validate() != nil || recipient.Suppressed || recipient.Query.TenantID != s.TenantID || recipient.Query.UserID != "" || recipient.User.ID != s.UserID || recipient.UserAuthorityVersion != a.User.Version || recipient.IdentifierAuthorityVersion != a.Identifier.Version || recipient.CredentialAuthorityVersion != a.Credential.Version {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, directory); err != nil {
		return err
	}
	if err := w.RequireRecipient(ctx, owner, recipient); err != nil {
		return err
	}
	if _, err := w.RequireRecipientCredential(ctx, owner, recipient, credential); err != nil {
		return err
	}
	if err := authority.RequireAuthority(ctx, w, policy.Scope, policy.Version, e.config.MaximumDuration); err != nil {
		return err
	}
	return e.primary.RequireTrustedDevicePasswordPrimary(ctx, w, owner, command, scope, record, recipient)
}

func trustedDevicePasswordSessionAdmission(c IdentifierAdmissionConfig, record session.Session, binding identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	deny := func() (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	s, err := record.Bindings()
	a, ae := s.Authority.Bindings()
	d, de := record.TrustedDeviceAuthentication().Bindings()
	if err != nil || ae != nil || de != nil || !c.valid() || s.TenantID != binding.TenantID || s.UserID != binding.UserID || s.Audience != c.Audience || s.Authentication.Kind != session.AuthenticationTrustedDevice || a.Organization.Present || a.Passkey.Present {
		return deny()
	}
	query := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: s.TenantID}
	keys, err := kernel.KernelAuthorityKeys(query, s.UserID)
	sessionKeys, se := SessionAuthorityKeys(s.TenantID, s.UserID, s.FamilyID, s.SessionID)
	factorKey, fe := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), PolicyNamespace: c.PolicyNamespace, SubjectID: authorization.SubjectID(s.UserID)}
	policyKey, pe := scope.Key()
	if err != nil || se != nil || fe != nil || pe != nil || a.Global.ScopeKey != keys.Global || a.Tenant.ScopeKey != keys.Tenant || a.User.ScopeKey != keys.User || a.Identifier.ScopeKey != keys.Identifier || a.Credential.ScopeKey != keys.Credential || a.SessionFamily.ScopeKey != sessionKeys.Family || a.SessionFamily.Version != s.FamilyVersion || a.Session.ScopeKey != sessionKeys.Session || a.Session.Version != s.Version || a.Authorization.ScopeKey != policyKey || a.Factor != (session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: d.FactorAuthorityVersion}}) {
		return deny()
	}
	ref := identity.CredentialRef{ID: identity.CredentialID(s.Authentication.CredentialID), TenantID: s.TenantID, UserID: s.UserID, Kind: c.CredentialKind, Owner: c.CredentialOwner, Version: s.Authentication.CredentialVersion}
	if ref.Validate(s.TenantID, s.UserID) != nil {
		return deny()
	}
	return kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}, kernel.CredentialAdmission{Credential: ref, UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}, kernel.UserAuthorizationAdmission{Scope: scope, Version: a.Authorization.Version}, nil
}

// Recover reads only original retained session issuance evidence. It never
// validates a credential again, rotates, issues or redelivers any bearer.
func (e *TrustedDeviceCompletionEffect) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.MFACompletionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || e == nil {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	if err := ctx.Err(); err != nil {
		return kernel.RecoveryUnknown, err
	}
	b, feature, life, err := w.FeatureScope(owner)
	if err != nil || feature.Operation != trustedDeviceCompletionSessionOperation() || life != (kernel.LifecyclePlan{EventType: "session.created.v1"}) {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	_, status, err := readNativeIssuanceIdentity(bounded, w, e.native.schema, b, life, trustedDeviceIssuanceDigest)
	return status, err
}

func trustedDeviceIssuanceDigest(binding [32]byte, user, id, family string, record []byte) [32]byte {
	return nativeIssuanceDigest("identity-session-trusted-device-issuance-v1\x00", binding, user, id, family, record)
}

// Format and encoders prevent implicit export of startup authority and keys.
func (*TrustedDeviceCompletionEffect) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.TrustedDeviceCompletionEffect(redacted)"))
}
func (*TrustedDeviceCompletionEffect) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*TrustedDeviceCompletionEffect) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceCompletionReceipt) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.TrustedDeviceCompletionReceipt(redacted)"))
}
func (TrustedDeviceCompletionReceipt) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (TrustedDeviceCompletionReceipt) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// trustedDeviceIssueTimeValid judges a new trusted-device session's device,
// continuation and proof deadlines on database time now. The application
// clock stamped the session and its primary proof, so they are judged at
// Session.DeadlineInstant: a stamp up to identity.MaximumStampLead ahead is
// admitted and every deadline is judged no earlier than now.
func trustedDeviceIssueTimeValid(record session.Session, purpose auth.Purpose, deviceUntil, continuationExpires, now time.Time) bool {
	s, err := record.Bindings()
	if err != nil {
		return false
	}
	at, err := record.DeadlineInstant(now)
	return err == nil && at.Before(deviceUntil) && at.Before(continuationExpires) &&
		s.Authentication.Proof.Validate(auth.ProofUse{Tenant: string(s.TenantID), Subject: string(s.UserID), Purpose: purpose, Audience: s.Audience, Now: at}) == nil
}
