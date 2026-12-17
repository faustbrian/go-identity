package reference

import (
	"fmt"
	"log/slog"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// AdminMFARecoveryIssueConfiguration independently selects native approval
// capture and recovery issuance after a committed administrative reset. It
// selects no reset operation, HTTP route, dispatch worker or recovery redemption.
// The graph supplies real password/TOTP cookie admission, protected command,
// encrypted delivery and template owners. No domain store or authority callback
// can be supplied here. RequestKeys must use the graph's current authorization;
// the native purpose-bound scopes separate approval capture from issuance.
// Retain the original preparation/signing/envelope keys for in-flight work.
type AdminMFARecoveryIssueConfiguration struct {
	RequestKeys        kernel.RequestKeyConfig
	Issuer             capabilitypg.IssuerConfig
	Preparation        capabilitypg.IssuancePreparationConfig
	Counters           riskpg.Config
	PolicyID           string
	ApprovalTTL        time.Duration
	TTL                time.Duration
	PreparationKey     string
	PreparationProfile [32]byte
	Endpoint           string
	AllowedEndpoints   []string
	Template           string
	TemplateVersion    uint32
	ProviderVersion    uint64
	Locales            []string
	ScopeKey           [32]byte
	Timeout            time.Duration
}

func (AdminMFARecoveryIssueConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.AdminMFARecoveryIssueConfiguration(redacted)"))
}

func (AdminMFARecoveryIssueConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (AdminMFARecoveryIssueConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (AdminMFARecoveryIssueConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.AdminMFARecoveryIssueConfiguration(redacted)")
}

type adminMFARecoveryIssueState struct {
	capture *sessionpg.AdminMFARecoveryIssueApprovalCapture
	issuer  *sessionpg.AdminMFARecoveryIssueExecutor
}

func validateAdminMFARecoveryIssueSelection(c StoreConfiguration, selected *AdminMFARecoveryIssueConfiguration) error {
	if selected == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_mfa_recovery_issue"}
	if c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil ||
		c.PasswordSignin.TOTP == nil || c.PasswordSignin.Native.Transport != password.CookieSignin {
		return invalid
	}
	ordinary, login := c.Session.Native, c.PasswordSignin.Native
	if login.Session != ordinary.Execution.Repository ||
		selected.Timeout < time.Millisecond || selected.Timeout > 5*time.Second || selected.Timeout > c.OTP.Timeout ||
		selected.Timeout > ordinary.MaximumDuration || selected.Timeout > c.OTP.Coordinator.MaximumDuration ||
		selected.RequestKeys.Policy.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion ||
		!sameServerAuthorization(selected.RequestKeys.Policy.Authorization, c.OTP.RequestKeys.Policy.Authorization) {
		return invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{c.OTP.Coordinator.QueryPolicy, c.OTP.Coordinator.AdmissionPolicy} {
		if policy == nil || policy.PolicyVersion != selected.RequestKeys.Policy.PolicyVersion ||
			!sameServerAuthorization(policy.Authorization, selected.RequestKeys.Policy.Authorization) {
			return invalid
		}
	}
	return nil
}

func composeAdminMFARecoveryIssue(c StoreConfiguration, d ReferenceDependencies, selected *AdminMFARecoveryIssueConfiguration) (*adminMFARecoveryIssueState, error) {
	if err := validateAdminMFARecoveryIssueSelection(c, selected); err != nil {
		return nil, err
	}
	if selected == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_mfa_recovery_issue"}
	n := *selected
	if d.PostgreSQL == nil || nilServerDependency(d.EnvelopeKeys) || n.Counters.Schema != c.Velocity.Schema ||
		n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy {
		return nil, invalid
	}
	// This native delivery owner verifies the once-generated grant against an
	// immutable KeySet before encrypting its exact template output.
	resolver, ok := n.Issuer.Crypto.Resolver.(*capability.KeySet)
	if !ok || resolver == nil {
		return nil, invalid
	}
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(mfa.AdminMFARecoveryCapabilityProfileConfig{
		Issuer: n.Issuer.Crypto.Issuer, Audience: n.Issuer.Audience,
	})
	if err != nil {
		return nil, err
	}
	issuer, err := capabilitypg.NewIssuer(n.Issuer)
	if err != nil {
		return nil, err
	}
	preparation, err := capabilitypg.NewIssuancePreparationCodec(issuer, n.Preparation)
	if err != nil {
		return nil, err
	}
	crypto, err := envelope.NewService(d.EnvelopeKeys)
	if err != nil {
		return nil, err
	}
	deliveryOwner, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, err
	}
	renderer, err := delivery.NewTemplateRenderer(c.Delivery.Templates)
	if err != nil {
		return nil, err
	}
	ordinary, login := c.Session.Native, c.PasswordSignin.Native
	validation := ordinary.Validation
	validation.Clock = ordinary.Execution.Clock
	coordinator := c.OTP.Coordinator
	coordinator.MaximumDuration = n.Timeout
	capture, err := sessionpg.NewAdminMFARecoveryIssueApprovalCapture(d.PostgreSQL, sessionpg.AdminMFARecoveryIssueApprovalCaptureConfig{
		Source:      sessionpg.SessionServiceConfig{Repository: ordinary.Execution.Repository, Profile: login.Profile, Validation: validation},
		Coordinator: coordinator, RequestKeys: n.RequestKeys, CSRF: login.CSRFKey, PolicyID: n.PolicyID,
		PolicyVersion: n.RequestKeys.Policy.PolicyVersion, AuditRetentionVersion: ordinary.Execution.AuditRetentionVersion,
		ApprovalTTL: n.ApprovalTTL,
	})
	if err != nil {
		return nil, err
	}
	executor, err := sessionpg.NewAdminMFARecoveryIssueExecutor(capture, sessionpg.AdminMFARecoveryIssueConfig{
		Delivery: mfapg.AdminMFARecoveryIssueDeliveryConfig{
			Issuer: issuer, Codec: preparation, Profile: profile, Delivery: deliveryOwner, Renderer: renderer, Resolver: resolver,
			Endpoint: n.Endpoint, AllowedEndpoints: n.AllowedEndpoints, Template: n.Template, TemplateVersion: n.TemplateVersion,
			ProviderVersion: n.ProviderVersion, Locales: n.Locales, ScopeKey: n.ScopeKey, Timeout: n.Timeout,
		},
		Counters: n.Counters, PreparationCrypto: crypto, PreparationKey: n.PreparationKey, PreparationProfile: n.PreparationProfile, TTL: n.TTL,
	})
	if err != nil {
		return nil, err
	}
	return &adminMFARecoveryIssueState{capture: capture, issuer: executor}, nil
}
