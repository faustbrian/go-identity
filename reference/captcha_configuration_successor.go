package reference

import (
	"context"
	"fmt"
	"io"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// ManagedCaptchaConfiguration opts into one site's two successive native
// configuration changes. The middle custody is shared by both transitions;
// the native owner authenticates all three against the same immutable site,
// policy, verification and replay scope. Caller and Coordinator policies are
// trusted service composition, never request-selected settings.
type ManagedCaptchaConfiguration struct {
	Site                   riskpg.CaptchaSiteAuthorityConfig
	Initial, Current, Next risk.CaptchaEvidenceCustody
	EvidenceKeys           []risk.EvidenceKey
	Caller                 authorization.DecisionContext
	Coordinator            kernel.CoordinatorConfig
	RetentionPolicyVersion uint64
}

// ManagedCaptchaConfigurationControls retains both original native executors.
// Initial is exclusively revision 1 to 2; Successor is revision 2 to 3.
// Either may read back the other's finished result unchanged through the
// shared Coordinator; neither executes or replaces the other's pending command.
type ManagedCaptchaConfigurationControls struct {
	Initial, Successor *riskpg.CaptchaSiteConfigurationChangeExecutor
}

// NewManagedCaptchaConfiguration composes the actual protected audit and
// canonical outbox contributors with the two native configuration executors.
// It borrows PostgreSQL, performs no IO, and creates no separate command owner,
// runtime registration or HTTP routes. Install and confirm the selected native
// migration histories and service epoch before issuing any command. The zero
// result has no executor and grants no operation authority.
func NewManagedCaptchaConfiguration(c ManagedCaptchaConfiguration, d ReferenceDependencies) (ManagedCaptchaConfigurationControls, error) {
	initial, successor, err := managedCaptchaConfigurationOwners(c)
	if err != nil {
		return ManagedCaptchaConfigurationControls{}, err
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return ManagedCaptchaConfigurationControls{}, err
	}
	outbox, err := identityoutbox.NewContributor()
	if err != nil {
		return ManagedCaptchaConfigurationControls{}, err
	}
	native := riskpg.CaptchaSiteConfigurationChangeExecutorConfig{Pool: d.PostgreSQL, Change: initial, Audit: audit, Lifecycle: outbox, Coordinator: c.Coordinator, Caller: c.Caller, RetentionPolicyVersion: c.RetentionPolicyVersion}
	first, err := riskpg.NewCaptchaSiteConfigurationChangeExecutor(native)
	if err != nil {
		return ManagedCaptchaConfigurationControls{}, err
	}
	native.Change = successor
	second, err := riskpg.NewCaptchaSiteConfigurationChangeExecutor(native)
	if err != nil {
		return ManagedCaptchaConfigurationControls{}, err
	}
	return ManagedCaptchaConfigurationControls{Initial: first, Successor: second}, nil
}

func managedCaptchaConfigurationOwners(c ManagedCaptchaConfiguration) (*riskpg.CaptchaSiteConfigurationChange, *riskpg.CaptchaSiteConfigurationChange, error) {
	site, err := riskpg.NewCaptchaSiteAuthority(c.Site)
	if err != nil {
		return nil, nil, err
	}
	initial, err := riskpg.NewCaptchaSiteConfigurationChange(riskpg.CaptchaSiteConfigurationChangeConfig{Authority: site, Current: c.Initial, Next: c.Current, EvidenceKeys: c.EvidenceKeys})
	if err != nil {
		return nil, nil, err
	}
	successor, err := riskpg.NewCaptchaSiteConfigurationSuccessor(riskpg.CaptchaSiteConfigurationChangeConfig{Authority: site, Current: c.Current, Next: c.Next, EvidenceKeys: c.EvidenceKeys})
	if err != nil {
		return nil, nil, err
	}
	return initial, successor, nil
}

// ManagedCaptchaConfigurationMigrationNamespace selects the independent native
// history for new Reference installations. An existing native installation
// must preserve its own already allocated history instead of moving it here.
const ManagedCaptchaConfigurationMigrationNamespace = "identity_risk_captcha_configuration"

// ManagedCaptchaConfigurationMigrationSource composes the exact native
// configuration-only schema and explicit genesis followed by the two successor
// expansion steps. Allocate permanent versions in order; an existing native
// prefix must keep its original allocations and initial custody. The native
// migration runner owns installation, ledger and readiness. No SQL or existing
// migration history is replaced by Reference. This source is not the separate
// provider-credential rotation history.
type ManagedCaptchaConfigurationMigrationSource struct {
	Configuration        ManagedCaptchaConfiguration
	SiteVersion          migrations.Version
	ConfigurationVersion migrations.Version
	ProvisioningVersion  migrations.Version
	SuccessorVersion     migrations.Version
	ValidationVersion    migrations.Version
}

func (s ManagedCaptchaConfigurationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.SiteVersion == 0 || s.ConfigurationVersion <= s.SiteVersion || s.ProvisioningVersion <= s.ConfigurationVersion || s.SuccessorVersion <= s.ProvisioningVersion || s.ValidationVersion <= s.SuccessorVersion {
		return nil, identity.InvalidInputError{Field: "reference_captcha_configuration_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	initial, _, err := managedCaptchaConfigurationOwners(s.Configuration)
	if err != nil {
		return nil, err
	}
	schema := s.Configuration.Site.Schema
	sources := []migrations.Source{
		riskpg.CaptchaSiteAuthorityMigrationSource{Schema: schema, Version: s.SiteVersion},
		riskpg.CaptchaSiteConfigurationMigrationSource{Schema: schema, Version: s.ConfigurationVersion},
		riskpg.CaptchaSiteVerifierProvisioningSource{Change: initial, Version: s.ProvisioningVersion},
		riskpg.CaptchaSiteConfigurationSuccessorMigrationSource{Schema: schema, Version: s.SuccessorVersion, ValidationVersion: s.ValidationVersion},
	}
	var history []migrations.Migration
	for _, source := range sources {
		steps, err := source.Load(ctx)
		if err != nil {
			return nil, err
		}
		history = append(history, steps...)
	}
	return history, nil
}

func (ManagedCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ManagedCaptchaConfiguration(redacted)")
}
func (ManagedCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ManagedCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (ManagedCaptchaConfigurationControls) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ManagedCaptchaConfigurationControls(redacted)")
}
func (ManagedCaptchaConfigurationControls) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ManagedCaptchaConfigurationControls) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (ManagedCaptchaConfigurationMigrationSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ManagedCaptchaConfigurationMigrationSource(redacted)")
}
func (ManagedCaptchaConfigurationMigrationSource) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ManagedCaptchaConfigurationMigrationSource) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
