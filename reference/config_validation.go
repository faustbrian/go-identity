package reference

import (
	"slices"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// ConfigValidationCode labels a rejected input or construction group. It
// carries only a fixed code, never a setting value or a borrowed handle.
type ConfigValidationCode string

const (
	ConfigValidationGraph                ConfigValidationCode = "identity.reference.selected_graph/invalid"
	ConfigValidationProfile              ConfigValidationCode = "identity.reference.deployment_profile/invalid"
	ConfigValidationBootstrap            ConfigValidationCode = "identity.reference.platform/bootstrap/enabled/invalid"
	ConfigValidationMigrationStartup     ConfigValidationCode = "identity.reference.migration/startup_mode/invalid"
	ConfigValidationMigrationLockTimeout ConfigValidationCode = "identity.reference.migration/lock_timeout/invalid"
	ConfigValidationCommandRetention     ConfigValidationCode = "identity.reference.migration/command_retention/invalid"
	ConfigValidationWorkerConcurrency    ConfigValidationCode = "identity.reference.worker/concurrency/invalid"
	ConfigValidationWorkerLease          ConfigValidationCode = "identity.reference.worker/claim_ttl/invalid"
	ConfigValidationWorkerDrain          ConfigValidationCode = "identity.reference.worker/drain_timeout/invalid"
	ConfigValidationTenantResolver       ConfigValidationCode = "identity.reference.tenant/resolver/invalid"
	ConfigValidationProviders            ConfigValidationCode = "identity.reference.provider_configuration/invalid"
	ConfigValidationPolicySet            ConfigValidationCode = "identity.reference.identity/policy_set/invalid"
	ConfigValidationTenantMapping        ConfigValidationCode = "identity.reference.tenant/host_mapping/invalid"
	ConfigValidationNetwork              ConfigValidationCode = "identity.reference.http/network/invalid"
	ConfigValidationConstruction         ConfigValidationCode = "identity.reference.server/invalid"
)

// ConfigValidationReport is a detached, redacted observation of the exact
// supported NewServer configuration. ConstructionChecked means the selected
// graph's full construction was attempted; early failures prevent that check.
// Failure codes are unique and sorted by code. Valid is true only after a
// successful construction check; it does not establish runtime readiness.
type ConfigValidationReport struct {
	Valid               bool                   `json:"valid"`
	ConstructionChecked bool                   `json:"construction_checked"`
	Failures            []ConfigValidationCode `json:"failures"`
}

// ValidateConfig validates the typed ReferenceConfig against the supplied
// sealed FeatureSet and its deployment dependencies. It collects independent
// safe input/binding failures and uses the existing HTTP network owner. When
// these pass it exercises the same construction used by NewServer, which may
// reject at its first dependent feature/router failure. No server escapes and
// no caller callback, external IO, migration, or startup is performed.
// Previously composed inputs and resources must remain stable during validation,
// just as for NewServer. This is not a full manifest or runtime validation.
func ValidateConfig(c ReferenceConfig, d ReferenceDependencies, f FeatureSet) ConfigValidationReport {
	failures := validateServerInputs(c, d, f)
	for _, code := range validateServerBindings(c, f) {
		if !slices.Contains(failures, code) {
			failures = append(failures, code)
		}
	}
	if _, err := identityhttp.NewNetworkResolver(c.HTTP.Network); err != nil {
		failures = append(failures, ConfigValidationNetwork)
	}
	if len(failures) != 0 {
		slices.Sort(failures)
		return ConfigValidationReport{Failures: failures}
	}
	if _, err := assembleServer(c, f, passwordLocalizationSelection{}); err != nil {
		return ConfigValidationReport{ConstructionChecked: true, Failures: []ConfigValidationCode{ConfigValidationConstruction}}
	}
	return ConfigValidationReport{Valid: true, ConstructionChecked: true, Failures: []ConfigValidationCode{}}
}

// validateServerInputs owns the original independent NewServer guards, without
// changing their ranges or interpreting upstream policy members locally.
func validateServerInputs(c ReferenceConfig, d ReferenceDependencies, f FeatureSet) []ConfigValidationCode {
	var failures []ConfigValidationCode
	s := f.state
	if s == nil || d.PostgreSQL == nil || d.PostgreSQL != s.pool {
		failures = append(failures, ConfigValidationGraph)
	}
	if (c.Profile != PostgresOnly && c.Profile != PostgresWithValkey) || (s != nil && !matchingProfile(c.Profile, s.durable)) {
		failures = append(failures, ConfigValidationProfile)
	}
	if c.Bootstrap.Enabled {
		failures = append(failures, ConfigValidationBootstrap)
	}
	if c.Migration.ApplyOnStartup {
		failures = append(failures, ConfigValidationMigrationStartup)
	}
	if c.Migration.LockTimeout < time.Millisecond || c.Migration.LockTimeout > 5*time.Minute {
		failures = append(failures, ConfigValidationMigrationLockTimeout)
	}
	if c.Migration.CommandRetention < time.Hour || c.Migration.CommandRetention > 87600*time.Hour {
		failures = append(failures, ConfigValidationCommandRetention)
	}
	if c.Workers.MaxConcurrency < 1 || c.Workers.MaxConcurrency > 1024 {
		failures = append(failures, ConfigValidationWorkerConcurrency)
	}
	if c.Workers.LeaseDuration < time.Second || c.Workers.LeaseDuration > time.Hour {
		failures = append(failures, ConfigValidationWorkerLease)
	}
	if c.Workers.DrainTimeout < time.Second || c.Workers.DrainTimeout > time.Hour {
		failures = append(failures, ConfigValidationWorkerDrain)
	}
	if nilServerDependency(c.Tenant.Resolver) {
		failures = append(failures, ConfigValidationTenantResolver)
	}
	if !validServerProviders(c.ProviderConfiguration) {
		failures = append(failures, ConfigValidationProviders)
	}
	// This owner validates all five required members without invoking them.
	if _, err := identity.NewPolicyEvaluator(c.Policies, identity.PolicyEvaluatorConfig{PolicyID: "reference-composition", PolicyVersion: 1, Reasons: []identity.PolicyReason{"composition"}, MaximumDuration: time.Second}); err != nil {
		failures = append(failures, ConfigValidationPolicySet)
	}
	return failures
}

func validServerProviders(providers []ProviderConfig) bool {
	if len(providers) > 64 {
		return false
	}
	for i, p := range providers {
		if !utf8.ValidString(p.Name) || len(p.Name) < 1 || len(p.Name) > 128 || !utf8.ValidString(p.Issuer) || len(p.Issuer) > 2048 || !utf8.ValidString(p.SecretReference) || len(p.SecretReference) > 4096 || p.Enabled {
			return false
		}
		for _, previous := range providers[:i] {
			if p.Name == previous.Name {
				return false
			}
		}
	}
	return true
}

func validateServerBindings(c ReferenceConfig, f FeatureSet) []ConfigValidationCode {
	var failures []ConfigValidationCode
	s := f.state
	if s == nil {
		return []ConfigValidationCode{ConfigValidationGraph}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed {
		failures = append(failures, ConfigValidationGraph)
	} else if !sameServerAuthorization(c.Policies.Authorize, s.features.authorize) {
		failures = append(failures, ConfigValidationPolicySet)
	}
	for _, host := range c.HTTP.Network.TenantHosts {
		if s.tenants[string(host.TenantID)] == nil {
			failures = append(failures, ConfigValidationTenantMapping)
			break
		}
	}
	return failures
}
