package reference

import (
	"context"
	"errors"
	"fmt"
	"io"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	clock "github.com/faustbrian/go-clock"
	httpclient "github.com/faustbrian/go-http-client/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// ManagedHIBPLifecycle opts one tenant's HIBP screening into the native
// lifecycle owners: provisioned cache profile, configuration generation,
// authoritative risk policy and kernel tenant directory authority. Current is
// the provisioned provider configuration; Next is its reviewed successor and
// must change MaxCandidateBytes. Policy is the native risk-policy owner for the
// same tenant and PolicyID/PolicyVersion. Caller names the trusted service
// subject; each native owner gets its own action and resource. Coordinator
// policies must authorize all three operations for that subject.
type ManagedHIBPLifecycle struct {
	Profile                 riskpg.HIBPCacheResetAuthorityConfig
	Current, Next           HIBPConfiguration
	ConfigurationGeneration uint64
	Policy                  riskpg.RiskPolicyChangeConfig
	GlobalAuthorityID       string
	Caller                  authorization.DecisionContext
	Coordinator             kernel.CoordinatorConfig
	RetentionPolicyVersion  uint64
}

// ManagedHIBPLifecycleControls retains the composed native owners. Screening
// is the provider password flows use: it requires the current configuration,
// risk policy and enabled tenant before and after provider IO. The executors
// are the native operator controls; they are not reachable from traffic.
type ManagedHIBPLifecycleControls struct {
	Screening      *HIBPCurrentPolicyScreening
	CacheReset     *riskpg.HIBPCacheResetExecutor
	NextCacheReset *riskpg.HIBPCacheResetExecutor
	Configuration  *riskpg.HIBPConfigurationChangeExecutor
	Policy         *riskpg.RiskPolicyChangeExecutor
	configuration  riskpg.HIBPConfigurationChangeConfig
	policyID       string
	cache          [2]*HIBPCacheScreening
}

// NewManagedHIBPLifecycle builds both provider Clients on the borrowed
// transport, then the native cache-reset, configuration and risk-policy
// executors with production audit and canonical outbox contributors, and the
// current-policy screening over them. It performs no database IO, installs no
// schema and initializes no authority. Close the controls after callers stop.
func NewManagedHIBPLifecycle(ctx context.Context, c ManagedHIBPLifecycle, d ReferenceDependencies, transport *httpclient.Client, wall clock.Clock) (_ *ManagedHIBPLifecycleControls, err error) {
	invalid := identity.InvalidInputError{Field: "reference_hibp_lifecycle"}
	p := c.Profile
	if ctx == nil || d.PostgreSQL == nil || transport == nil || wall == nil || c.Current.PolicyVersion != p.ConfigurationVersion || c.Next.PolicyVersion == p.ConfigurationVersion ||
		c.Policy.TenantID != p.TenantID || c.Policy.PolicyID != p.PolicyID || c.Policy.PolicyVersion != p.PolicyVersion || c.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount ||
		c.Caller.Request.Tenant != authorization.TenantID(p.TenantID) || uint64(c.Caller.PolicyRevision) != p.PolicyVersion {
		return nil, invalid
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := identityoutbox.NewContributor()
	if err != nil {
		return nil, err
	}
	caller := func(action string, resource authorization.Resource) authorization.DecisionContext {
		dc := c.Caller.Clone()
		dc.Request.Action, dc.Request.Resource = authorization.Action(action), resource
		return dc
	}
	profile := authorization.Resource{Type: kernel.HIBPConfigurationResource, ID: authorization.ResourceID(p.ProfileID)}
	resetCaller := caller(identity.HIBPCacheResetOperation().OperationID, profile)
	reset := func(version string) (*riskpg.HIBPCacheResetExecutor, error) {
		cfg := p
		cfg.ConfigurationVersion = version
		a, err := riskpg.NewHIBPCacheResetAuthority(cfg)
		if err != nil {
			return nil, err
		}
		return riskpg.NewHIBPCacheResetExecutor(riskpg.HIBPCacheResetExecutorConfig{Pool: d.PostgreSQL, Authority: a, Audit: audit, Lifecycle: outbox, Coordinator: c.Coordinator, Caller: resetCaller, RetentionPolicyVersion: c.RetentionPolicyVersion, GlobalAuthorityID: c.GlobalAuthorityID})
	}
	out := &ManagedHIBPLifecycleControls{policyID: c.Policy.PolicyID}
	defer func() {
		if err != nil {
			err = errors.Join(err, out.Close(ctx))
		}
	}()
	if out.CacheReset, err = reset(c.Current.PolicyVersion); err != nil {
		return nil, err
	}
	if out.NextCacheReset, err = reset(c.Next.PolicyVersion); err != nil {
		return nil, err
	}
	for i, pair := range []struct {
		config HIBPConfiguration
		reset  *riskpg.HIBPCacheResetExecutor
	}{{c.Current, out.CacheReset}, {c.Next, out.NextCacheReset}} {
		if out.cache[i], err = NewHIBPCacheScreening(ctx, pair.config, transport, wall, c.Policy.Current, pair.reset); err != nil {
			return nil, err
		}
	}
	out.configuration = riskpg.HIBPConfigurationChangeConfig{Profile: p, Current: out.cache[0].ConfigurationBinding(), Next: out.cache[1].ConfigurationBinding(), ConfigurationGeneration: c.ConfigurationGeneration}
	change, err := riskpg.NewHIBPConfigurationChangeAuthority(out.configuration)
	if err != nil {
		return nil, err
	}
	if out.Configuration, err = riskpg.NewHIBPConfigurationChangeExecutor(riskpg.HIBPConfigurationChangeExecutorConfig{Pool: d.PostgreSQL, Authority: change, Audit: audit, Lifecycle: outbox, Coordinator: c.Coordinator, Caller: caller(identity.HIBPConfigurationChangeOperation().OperationID, profile), RetentionPolicyVersion: c.RetentionPolicyVersion, GlobalAuthorityID: c.GlobalAuthorityID}); err != nil {
		return nil, err
	}
	policy, err := riskpg.NewRiskPolicyChangeAuthority(c.Policy)
	if err != nil {
		return nil, err
	}
	policyResource := authorization.Resource{Type: kernel.RiskPolicyResource, ID: authorization.ResourceID(c.Policy.RiskPolicyID)}
	if out.Policy, err = riskpg.NewRiskPolicyChangeExecutor(riskpg.RiskPolicyChangeExecutorConfig{Pool: d.PostgreSQL, Authority: policy, Audit: audit, Lifecycle: outbox, Coordinator: c.Coordinator, Caller: caller(identity.RiskPolicyChangeOperation().OperationID, policyResource), RetentionPolicyVersion: c.RetentionPolicyVersion}); err != nil {
		return nil, err
	}
	if out.Screening, err = NewHIBPCurrentPolicyScreening(out.cache[0], out.cache[1], out.Configuration, out.Policy); err != nil {
		return nil, err
	}
	return out, nil
}

// Assess screens a password candidate for a flow that does not track native
// versions. It sets request.PolicyVersion to the current provider
// configuration and the attribution's PolicyVersion to the current risk
// policy, read from the native owners, then calls Screening. Screening checks
// the full native state again before and after provider IO, so a version
// changed after this read denies instead of passing. Attribution is required
// and must name the lifecycle risk policy's PolicyID, so the recorded HIBP
// event pairs that policy with its own version; another policy is refused.
func (c *ManagedHIBPLifecycleControls) Assess(ctx context.Context, request hibp.CheckRequest) (risk.Signal, error) {
	if ctx == nil || c == nil || c.Screening == nil || c.Configuration == nil || c.Policy == nil || request.Attribution == nil || request.Attribution.PolicyID != c.policyID {
		return risk.Signal{}, hibp.ErrInvalidRequest
	}
	configuration, err := c.Configuration.CurrentConfiguration(ctx)
	if err != nil {
		return risk.Signal{}, err
	}
	policy, err := c.Policy.CurrentPolicy(ctx)
	if err != nil {
		return risk.Signal{}, err
	}
	attribution := *request.Attribution
	attribution.PolicyVersion = policy.Binding().Version()
	request.PolicyVersion, request.Attribution = configuration.Binding().Version(), &attribution
	return c.Screening.Assess(ctx, request)
}

// Close drains and closes both provider Clients. Stop and join callers first.
func (c *ManagedHIBPLifecycleControls) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	var err error
	for _, cache := range c.cache {
		if cache != nil {
			err = errors.Join(err, cache.Close(ctx))
		}
	}
	return err
}

// MigrationSource returns the native history for these exact controls. The
// configuration enrollment records the actual Client bindings, so it can only
// be built from composed controls, never from labels.
func (c *ManagedHIBPLifecycleControls) MigrationSource(l ManagedHIBPLifecycle, v ManagedHIBPLifecycleVersions) ManagedHIBPLifecycleMigrationSource {
	return ManagedHIBPLifecycleMigrationSource{configuration: c.configuration, policy: l.Policy, versions: v}
}

// ManagedHIBPLifecycleMigrationNamespace selects the independent native history
// for new Reference installations of this profile.
const ManagedHIBPLifecycleMigrationNamespace = "identity_risk_hibp_lifecycle"

// ManagedHIBPLifecycleVersions allocates permanent, strictly ordered versions.
// Configuration reserves four consecutive versions starting at its value.
type ManagedHIBPLifecycleVersions struct {
	Cache, Provisioning, Configuration, Enrollment, Policy, PolicyProvisioning migrations.Version
}

// ManagedHIBPLifecycleMigrationSource installs the cache-reset schema, the
// opaque profile at revision one, the configuration schema, the actual current
// Client enrollment at generation one, and the risk-policy schema and initial
// policy. The kernel directory authority and service epochs are separate
// prerequisites. The native migration runner owns ledger and readiness.
type ManagedHIBPLifecycleMigrationSource struct {
	configuration riskpg.HIBPConfigurationChangeConfig
	policy        riskpg.RiskPolicyChangeConfig
	versions      ManagedHIBPLifecycleVersions
}

func (s ManagedHIBPLifecycleMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	v := s.versions
	if ctx == nil || !s.configuration.Current.Valid() || v.Cache == 0 || v.Provisioning <= v.Cache || v.Configuration <= v.Provisioning || v.Enrollment <= v.Configuration+3 || v.Policy <= v.Enrollment || v.PolicyProvisioning <= v.Policy {
		return nil, identity.InvalidInputError{Field: "reference_hibp_lifecycle_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	schema := s.configuration.Profile.Schema
	sources := []migrations.Source{
		riskpg.HIBPCacheResetMigrationSource{Schema: schema, Version: v.Cache},
		riskpg.HIBPCacheResetProvisioningSource{Config: s.configuration.Profile, Version: v.Provisioning},
		riskpg.HIBPConfigurationMigrationSource{Schema: schema, Version: v.Configuration},
		riskpg.HIBPConfigurationEnrollmentSource{Config: s.configuration, ExpectedRevision: 1, Version: v.Enrollment},
		riskpg.RiskPolicyMigrationSource{Schema: s.policy.Schema, Version: v.Policy},
		riskpg.RiskPolicyProvisioningSource{Config: s.policy, Version: v.PolicyProvisioning},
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

func (ManagedHIBPLifecycle) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ManagedHIBPLifecycle(redacted)")
}
func (ManagedHIBPLifecycle) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (ManagedHIBPLifecycle) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

func (ManagedHIBPLifecycleControls) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ManagedHIBPLifecycleControls(redacted)")
}
func (ManagedHIBPLifecycleControls) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ManagedHIBPLifecycleControls) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (ManagedHIBPLifecycleMigrationSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.ManagedHIBPLifecycleMigrationSource(redacted)")
}
func (ManagedHIBPLifecycleMigrationSource) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (ManagedHIBPLifecycleMigrationSource) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
