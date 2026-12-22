package reference

import (
	"fmt"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// EmailOTPResetConfiguration selects only native sessionless email-code reset
// on the graph's PasswordReset owner. OTP, PasswordSignin, Session and Delivery
// must already describe the same primary authority/session namespace. The graph
// supplies actual store, codec, retained flow keys and delivery; no injected
// service or caller-supplied recipient is accepted. CallbackURL is the base
// owner's hidden capability destination, not a browser redirect. PreAuth has an
// empty callback, no Remember choice and an independently bound mailbox.
// Construction copies locale/key custody without IO; inputs are not concurrently
// mutable. HTTP selection is separate and optional.
type EmailOTPResetConfiguration struct {
	// MigrationPhase first exposes expansion only, then validation. Runtime
	// handles and HTTP remain closed until the validation phase is selected.
	MigrationPhase    EmailOTPResetMigrationPhase
	ConfigurationID   string
	CallbackURL       string
	CodePolicy        otp.AttemptPolicy
	TemplateID        string
	TemplateVersion   uint32
	ProviderVersion   uint64
	LocaleChain       []string
	IdentifierKey     [32]byte
	AttemptKeyVersion uint32
	PreAuth           PasswordPreAuthConfiguration
}

// EmailOTPResetMigrationPhase keeps the native CHECK expansion and validation
// in separate existing Reference migration transactions.
type EmailOTPResetMigrationPhase uint8

const (
	// EmailOTPResetExpand installs only compatible expansion; no reset runtime.
	EmailOTPResetExpand EmailOTPResetMigrationPhase = iota + 1
	// EmailOTPResetValidate adds validation after expansion is recorded and
	// permits runtime only after every owning migration is installed.
	EmailOTPResetValidate
)

type emailOTPResetState struct {
	owner         *passwordpg.EmailOTPResetService
	preauth       *session.PreAuthIssuer
	config        EmailOTPResetConfiguration
	policyID      string
	policyVersion uint64
}

func composeEmailOTPReset(c StoreConfiguration, d ReferenceDependencies, base *passwordpg.ResetService) (*emailOTPResetState, error) {
	if c.EmailOTPReset == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_email_otp_reset"}
	if base == nil || d.PostgreSQL == nil || c.PasswordReset == nil || c.PasswordSignin == nil || c.Session == nil || c.OTP == nil || c.Delivery == nil {
		return nil, invalid
	}
	p, o, n := *c.EmailOTPReset, c.OTP, c.PasswordReset.Native
	if p.MigrationPhase != EmailOTPResetExpand && p.MigrationPhase != EmailOTPResetValidate {
		return nil, invalid
	}
	pre := p.PreAuth
	if n.Request == nil || n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil {
		return nil, invalid
	}
	sameBrowserNamespace := n.Session.Schema == o.Store.PreAuth.Schema && n.Session.Schema == c.Session.Native.Execution.Repository.Schema
	flowKeyAvailable := uint64(pre.FlowKeyIndex) < uint64(len(c.PasswordSignin.Native.FlowKeys))
	if !sameBrowserNamespace || !flowKeyAvailable || pre.CallbackURL != "" || !slices.Contains(n.Origins, pre.Origin) || !slices.Contains(n.Profile.Callbacks, p.CallbackURL) {
		return nil, invalid
	}
	if !sameServerAuthorization(n.Coordinator.QueryPolicy.Authorization, o.RequestKeys.Policy.Authorization) || !sameServerAuthorization(n.Coordinator.AdmissionPolicy.Authorization, o.RequestKeys.Policy.Authorization) || n.Coordinator.QueryPolicy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || n.Coordinator.AdmissionPolicy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion {
		return nil, invalid
	}
	codec, err := otppg.NewAttemptCodec(o.Codec)
	if err != nil {
		return nil, err
	}
	store := o.Store
	store.Codec = codec
	p.LocaleChain = slices.Clone(p.LocaleChain)
	issuance := otppg.EmailPasswordResetIssuerConfig{
		Store: store, Policy: p.CodePolicy, TemplateID: p.TemplateID,
		TemplateVersion: p.TemplateVersion, ProviderVersion: p.ProviderVersion,
		LocaleChain: p.LocaleChain, Templates: c.Delivery.Templates,
	}
	selected := passwordpg.EmailOTPResetConfig{
		ConfigurationID: p.ConfigurationID, CallbackURL: p.CallbackURL, Issuance: issuance,
		FlowKeys:      slices.Clone(c.PasswordSignin.Native.FlowKeys),
		IdentifierKey: p.IdentifierKey, AttemptKeyVersion: p.AttemptKeyVersion,
		FactorProfiles: mfapg.FactorProfiles{OTP: true, SecurityKeys: c.SecurityKeys != nil},
	}
	owner, err := passwordpg.NewEmailOTPResetService(base, selected)
	if err != nil {
		return nil, err
	}
	version := n.Coordinator.AdmissionPolicy.PolicyVersion
	executorConfig := sessionpg.PreAuthIssueExecutorConfig{
		Repository: n.Session, Coordinator: n.Coordinator, Authorization: n.Coordinator.QueryPolicy.Authorization,
		Clock: clock.System{}, ActorID: pre.ActorID, Purpose: session.PreAuthEmailOTPPasswordRecovery,
		Action: session.EmailOTPPasswordRecoveryAction, Origin: pre.Origin,
		PolicyID: n.PolicyID, PolicyVersion: version, AuditRetentionVersion: pre.AuditRetentionVersion,
	}
	executor, err := sessionpg.NewPreAuthIssueExecutor(d.PostgreSQL, executorConfig)
	if err != nil {
		return nil, err
	}
	issuerConfig := session.PreAuthIssuerConfig{
		ActorID: pre.ActorID, Purpose: session.PreAuthEmailOTPPasswordRecovery,
		Action: session.EmailOTPPasswordRecoveryAction, Origin: pre.Origin,
		PolicyID: n.PolicyID, PolicyVersion: version, Clock: clock.System{},
		MaximumDuration: n.Session.MaximumDuration, FlowTTL: pre.FlowTTL,
		LookupKey: c.PasswordSignin.Native.FlowKeys[pre.FlowKeyIndex], TokenSize: pre.TokenSize, Cookie: pre.Cookie,
	}
	issuer, err := session.NewPreAuthIssuer(executor, issuerConfig)
	if err != nil {
		return nil, err
	}
	return &emailOTPResetState{owner: owner, preauth: issuer, config: p, policyID: n.PolicyID, policyVersion: version}, nil
}

// Format redacts mailbox keys and trusted deployment custody.
func (EmailOTPResetConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailOTPResetConfiguration(redacted)"))
}

// MarshalJSON rejects implicit deployment export.
func (EmailOTPResetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText rejects implicit deployment export.
func (EmailOTPResetConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// HTTPEmailOTPResetConfiguration opts into the published Send/reset/recover
// feature and named original recovery browser. Native selection alone exposes
// no routes. Actor and policy revision are trusted deployment configuration.
type HTTPEmailOTPResetConfiguration struct {
	ActorID        identity.ActorID
	PolicyRevision authorization.Revision
	// Address is the transport's bounded policy for the same native mailbox
	// profile. Native original-browser binding independently rejects drift.
	Address email.AddressPolicy
}

// Format redacts trusted transport policy.
func (HTTPEmailOTPResetConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.HTTPEmailOTPResetConfiguration(redacted)"))
}

// MarshalJSON rejects implicit transport configuration export.
func (HTTPEmailOTPResetConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText rejects implicit transport configuration export.
func (HTTPEmailOTPResetConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

type emailOTPResetHTTPState struct {
	config   HTTPEmailOTPResetConfiguration
	original *preAuthHTTPState
	rate     *identityhttp.ChallengeVerificationRateLimiter
}

func composeEmailOTPResetHTTP(c StoreConfiguration, native *emailOTPResetState, original *preAuthHTTPState, shared *httpRateState) (*emailOTPResetHTTPState, error) {
	if c.HTTPEmailOTPReset == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_email_otp_reset"}
	if c.EmailOTPReset == nil || native == nil || original == nil || original.device == nil || shared == nil || c.HTTPRate == nil {
		return nil, invalid
	}
	p := *c.HTTPEmailOTPReset
	pre := native.config.PreAuth
	if native.config.MigrationPhase != EmailOTPResetValidate {
		return nil, invalid
	}
	if _, err := email.NewAddressParser(p.Address); err != nil {
		return nil, invalid
	}
	if p.ActorID == "" || p.ActorID != pre.ActorID || p.PolicyRevision == 0 || uint64(p.PolicyRevision) != native.policyVersion || pre.FlowTTL != 5*time.Minute || pre.Origin != original.deployment.Origin {
		return nil, invalid
	}
	if !sameEmailOTPResetCookie(pre.Cookie, original.deployment.Cookie) {
		return nil, invalid
	}
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: shared.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
	if err != nil {
		return nil, err
	}
	copy := *original
	device := *original.device
	device.Keys = slices.Clone(device.Keys)
	copy.device = &device
	return &emailOTPResetHTTPState{config: p, original: &copy, rate: rate}, nil
}

func (h *emailOTPResetHTTPState) close() {
	if h != nil && h.rate != nil {
		_ = h.rate.Close()
	}
}

func sameEmailOTPResetCookie(a, b session.CookiePolicy) bool {
	if _, err := a.DeletionAttributes(); err != nil {
		return false
	}
	_, err := b.DeletionAttributes()
	return err == nil && a == b
}
