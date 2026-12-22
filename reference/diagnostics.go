package reference

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// DiagnosticsSelector selects one closed, data-only diagnostic section.
// Zero and unrecognized values are invalid.
type DiagnosticsSelector uint8

const (
	// DiagnosticDeployment selects only the deployment profile, HTTP handler
	// timeout and probe budget.
	DiagnosticDeployment DiagnosticsSelector = iota + 1
	// DiagnosticStartupLifecycle selects the in-memory startup observation.
	DiagnosticStartupLifecycle
	// DiagnosticMigration selects only immutable migration execution bounds
	// and the explicit Apply selection, not history or execution authority.
	DiagnosticMigration
	// DiagnosticPostgreSQL selects the primary pool's configured open-connection
	// ceiling, not connection activity or readiness.
	DiagnosticPostgreSQL
	// DiagnosticDeliveryWorkers selects retained delivery selection and the
	// graph-wide sender ceiling, not individual delivery policy limits.
	DiagnosticDeliveryWorkers
	// DiagnosticHTTPTransportLimits selects the constructed router's ordinary
	// parsed-request and handler bounds, not raw server or protocol limits.
	DiagnosticHTTPTransportLimits
	// DiagnosticOrganizationLimits selects retained organization limits and
	// optional profile selections, not current usage or permissions.
	DiagnosticOrganizationLimits
	// DiagnosticHTTPPreAuthSessionLifetime selects only the configured lifetime
	// of HTTP pre-auth's eventual session, before remember-policy resolution.
	DiagnosticHTTPPreAuthSessionLifetime
	// DiagnosticHTTPEnterpriseSAMLSessionLifetime selects the independent HTTP
	// SAML session policy, not pre-auth or native-only issuance.
	DiagnosticHTTPEnterpriseSAMLSessionLifetime
	// DiagnosticSCIMProtocolLimits selects ordinary resource and Bulk metadata,
	// not connection administration limits or provisioning authority.
	DiagnosticSCIMProtocolLimits
	// DiagnosticDomainProofPolicy selects retained initial domain policy
	// metadata, not domain evidence or verification results.
	DiagnosticDomainProofPolicy
	// DiagnosticLocalizationConfiguration selects the retained catalog locales
	// and default, not message content or request-specific language resolution.
	DiagnosticLocalizationConfiguration
	// DiagnosticDeliveryConfiguration selects all retained delivery policy
	// limits and the optional callback body budget, not graph-wide capacity.
	DiagnosticDeliveryConfiguration
)

// DiagnosticsContext is an immutable selection of safe sections. Zero is
// invalid. It carries no free-form selectors, configuration or credentials.
type DiagnosticsContext struct {
	deployment                        bool
	lifecycle                         bool
	migration                         bool
	postgresql                        bool
	deliveryWorkers                   bool
	httpTransportLimits               bool
	organizationLimits                bool
	httpPreAuthSessionLifetime        bool
	httpEnterpriseSAMLSessionLifetime bool
	scimProtocolLimits                bool
	domainProofPolicy                 bool
	localizationConfiguration         bool
	deliveryConfiguration             bool
}

// NewDiagnosticsContext accepts any nonempty subset of known selectors, without
// duplicates. Unknown or absent selections are invalid; input order is immaterial.
func NewDiagnosticsContext(selectors ...DiagnosticsSelector) (DiagnosticsContext, error) {
	invalid := identity.InvalidInputError{Field: "reference_diagnostics_context"}
	if len(selectors) < 1 || len(selectors) > 13 {
		return DiagnosticsContext{}, invalid
	}
	var selected DiagnosticsContext
	for _, selector := range selectors {
		switch selector {
		case DiagnosticDeployment:
			if selected.deployment {
				return DiagnosticsContext{}, invalid
			}
			selected.deployment = true
		case DiagnosticStartupLifecycle:
			if selected.lifecycle {
				return DiagnosticsContext{}, invalid
			}
			selected.lifecycle = true
		case DiagnosticMigration:
			if selected.migration {
				return DiagnosticsContext{}, invalid
			}
			selected.migration = true
		case DiagnosticPostgreSQL:
			if selected.postgresql {
				return DiagnosticsContext{}, invalid
			}
			selected.postgresql = true
		case DiagnosticDeliveryWorkers:
			if selected.deliveryWorkers {
				return DiagnosticsContext{}, invalid
			}
			selected.deliveryWorkers = true
		case DiagnosticHTTPTransportLimits:
			if selected.httpTransportLimits {
				return DiagnosticsContext{}, invalid
			}
			selected.httpTransportLimits = true
		case DiagnosticOrganizationLimits:
			if selected.organizationLimits {
				return DiagnosticsContext{}, invalid
			}
			selected.organizationLimits = true
		case DiagnosticHTTPPreAuthSessionLifetime:
			if selected.httpPreAuthSessionLifetime {
				return DiagnosticsContext{}, invalid
			}
			selected.httpPreAuthSessionLifetime = true
		case DiagnosticHTTPEnterpriseSAMLSessionLifetime:
			if selected.httpEnterpriseSAMLSessionLifetime {
				return DiagnosticsContext{}, invalid
			}
			selected.httpEnterpriseSAMLSessionLifetime = true
		case DiagnosticSCIMProtocolLimits:
			if selected.scimProtocolLimits {
				return DiagnosticsContext{}, invalid
			}
			selected.scimProtocolLimits = true
		case DiagnosticDomainProofPolicy:
			if selected.domainProofPolicy {
				return DiagnosticsContext{}, invalid
			}
			selected.domainProofPolicy = true
		case DiagnosticLocalizationConfiguration:
			if selected.localizationConfiguration {
				return DiagnosticsContext{}, invalid
			}
			selected.localizationConfiguration = true
		case DiagnosticDeliveryConfiguration:
			if selected.deliveryConfiguration {
				return DiagnosticsContext{}, invalid
			}
			selected.deliveryConfiguration = true
		default:
			return DiagnosticsContext{}, invalid
		}
	}
	return selected, nil
}

// DeploymentDiagnostics is detached, explicitly safe metadata from a
// constructed server, not its complete configuration or a readiness result.
type DeploymentDiagnostics struct {
	Profile     DeploymentProfile
	ProbeBudget time.Duration
	// HandlerTimeout is the validated HTTP router limit, not the capped probe
	// budget or a guarantee of how long an individual request may run.
	HandlerTimeout time.Duration
}

// DiagnosticsStartupState is a detached, in-memory startup observation. It
// says nothing about listener binding, native readiness or admission authority.
type DiagnosticsStartupState string

const (
	// DiagnosticsStarting means the graph has not yet published initialization.
	DiagnosticsStarting DiagnosticsStartupState = "starting"
	// DiagnosticsInitialized means the graph has published initialization.
	DiagnosticsInitialized DiagnosticsStartupState = "initialized"
	// DiagnosticsStopped means the graph has closed and will not restart.
	DiagnosticsStopped DiagnosticsStartupState = "stopped"
)

// DiagnosticsSummary contains only the requested, detached safe sections.
// Its zero value represents no observation. Copies are safe for concurrent reads.
type DiagnosticsSummary struct {
	deployment                           DeploymentDiagnostics
	lifecycle                            DiagnosticsStartupState
	migration                            MigrationDiagnostics
	postgresql                           PostgreSQLMetadata
	hasPostgreSQL                        bool
	deliveryWorkers                      DeliveryWorkerMetadata
	hasDeliveryWorkers                   bool
	httpTransportLimits                  HTTPTransportLimitsMetadata
	hasHTTPTransportLimits               bool
	organizationLimits                   OrganizationLimitMetadata
	hasOrganizationLimits                bool
	httpPreAuthSessionLifetime           SessionLifetimeMetadata
	hasHTTPPreAuthSessionLifetime        bool
	httpEnterpriseSAMLSessionLifetime    SessionLifetimeMetadata
	hasHTTPEnterpriseSAMLSessionLifetime bool
	scimProtocolLimits                   SCIMProtocolLimitsMetadata
	hasSCIMProtocolLimits                bool
	domainProofPolicy                    DomainProofPolicyMetadata
	hasDomainProofPolicy                 bool
	localizationConfiguration            *LocalizationConfigurationMetadata
	deliveryConfiguration                *DeliveryConfigurationMetadata
}

// Deployment returns the selected immutable deployment metadata, if present.
func (summary DiagnosticsSummary) Deployment() (DeploymentDiagnostics, bool) {
	return summary.deployment, summary.deployment.Profile != 0
}

// Lifecycle returns the selected startup observation, if present.
func (summary DiagnosticsSummary) Lifecycle() (DiagnosticsStartupState, bool) {
	return summary.lifecycle, summary.lifecycle != ""
}

// Migration returns the selected immutable migration metadata, if present.
func (summary DiagnosticsSummary) Migration() (MigrationDiagnostics, bool) {
	return summary.migration, summary.migration.StartupMode != ""
}

// PostgreSQL returns selected metadata from the borrowed pool, if available.
// A false result means it was unselected or the pool metadata was unavailable.
func (summary DiagnosticsSummary) PostgreSQL() (PostgreSQLMetadata, bool) {
	return summary.postgresql, summary.hasPostgreSQL
}

// DeliveryWorkers returns selected metadata of the composed worker graph, if
// available. A composed graph with delivery disabled returns zero metadata and
// true; unselected, absent or incomplete graph metadata returns false.
func (summary DiagnosticsSummary) DeliveryWorkers() (DeliveryWorkerMetadata, bool) {
	return summary.deliveryWorkers, summary.hasDeliveryWorkers
}

// LocalizationConfiguration returns the selected retained catalog locales and
// default, if the composed locale-preference owner was available. False means
// unselected or unavailable, not a universal fallback. Each read owns its locale
// slice, including reads from copies of the same immutable summary.
func (summary DiagnosticsSummary) LocalizationConfiguration() (LocalizationConfigurationMetadata, bool) {
	if summary.localizationConfiguration == nil {
		return LocalizationConfigurationMetadata{}, false
	}
	metadata := *summary.localizationConfiguration
	metadata.Locales = slices.Clone(metadata.Locales)
	return metadata, true
}

// ReferenceDiagnosticsRequest selects the safe diagnostic context. No
// additional configuration, authority or caller-supplied values are accepted.
type ReferenceDiagnosticsRequest struct{ Context DiagnosticsContext }

// ReferenceDiagnosticsResult contains only the requested safe summary.
type ReferenceDiagnosticsResult struct{ Summary DiagnosticsSummary }

// ReferenceDiagnostics is a bounded direct read on a constructed server. It
// uses the selected retained owner metadata and existing startup lifecycle
// without native probes, callbacks, network I/O, or mutation. Only the operator
// who already owns the server handle invokes it; no transport is introduced.
// A closed server can still report stopped and detached immutable metadata.
// Nil/zero server, nil context or absent selection are invalid. Cancellation
// and deadlines return no partial summary. The result is not readiness, a
// complete configuration manifest, or a permission decision.
func (s *Server) ReferenceDiagnostics(ctx context.Context, req ReferenceDiagnosticsRequest) (ReferenceDiagnosticsResult, error) {
	if s == nil || s.state == nil || ctx == nil || req.Context == (DiagnosticsContext{}) {
		return ReferenceDiagnosticsResult{}, identity.InvalidInputError{Field: "reference_diagnostics"}
	}
	if err := ctx.Err(); err != nil {
		return ReferenceDiagnosticsResult{}, err
	}
	var summary DiagnosticsSummary
	if req.Context.deployment {
		// All fields come from immutable composition, not the original configuration.
		profile := PostgresWithValkey
		if s.state.durable {
			profile = PostgresOnly
		}
		summary.deployment = DeploymentDiagnostics{Profile: profile, ProbeBudget: s.budget, HandlerTimeout: s.handlerTimeout}
	}
	if req.Context.migration {
		summary.migration = s.state.migrationDiagnostics()
	}
	if req.Context.postgresql {
		stores := StoreSet{state: s.state}
		summary.postgresql, summary.hasPostgreSQL = stores.PostgreSQLMetadata()
	}
	if req.Context.deliveryWorkers {
		workers := WorkerSet{state: s.state}
		summary.deliveryWorkers, summary.hasDeliveryWorkers = workers.DeliveryMetadata()
	}
	if req.Context.httpTransportLimits {
		summary.httpTransportLimits, summary.hasHTTPTransportLimits = s.HTTPTransportLimitsMetadata()
	}
	if req.Context.organizationLimits {
		stores := StoreSet{state: s.state}
		summary.organizationLimits, summary.hasOrganizationLimits = stores.OrganizationLimitMetadata()
	}
	if req.Context.httpPreAuthSessionLifetime {
		stores := StoreSet{state: s.state}
		summary.httpPreAuthSessionLifetime, summary.hasHTTPPreAuthSessionLifetime = stores.HTTPPreAuthSessionLifetimeMetadata()
	}
	if req.Context.httpEnterpriseSAMLSessionLifetime {
		stores := StoreSet{state: s.state}
		summary.httpEnterpriseSAMLSessionLifetime, summary.hasHTTPEnterpriseSAMLSessionLifetime = stores.HTTPEnterpriseSAMLSessionLifetimeMetadata()
	}
	if req.Context.scimProtocolLimits {
		stores := StoreSet{state: s.state}
		summary.scimProtocolLimits, summary.hasSCIMProtocolLimits = stores.SCIMProtocolLimitsMetadata()
	}
	if req.Context.domainProofPolicy {
		features := FeatureSet{state: s.state}
		summary.domainProofPolicy, summary.hasDomainProofPolicy = features.DomainProofPolicyMetadata()
	}
	if req.Context.localizationConfiguration {
		features := FeatureSet{state: s.state}
		if metadata, present := features.LocalizationConfigurationMetadata(); present {
			summary.localizationConfiguration = &metadata
		}
	}
	if req.Context.deliveryConfiguration {
		features := FeatureSet{state: s.state}
		if metadata, present := features.DeliveryConfigurationMetadata(); present {
			summary.deliveryConfiguration = &metadata
		}
	}
	if req.Context.lifecycle {
		// Reference's lifecycle is a graph state; its Running value does not
		// establish an HTTP listener or dependency readiness.
		switch s.lifecycle() {
		case identityhttp.ServerStarting:
			summary.lifecycle = DiagnosticsStarting
		case identityhttp.ServerRunning:
			summary.lifecycle = DiagnosticsInitialized
		case identityhttp.ServerStopped:
			summary.lifecycle = DiagnosticsStopped
		case identityhttp.ServerNew, identityhttp.ServerDraining:
			return ReferenceDiagnosticsResult{}, identity.UnavailableError{}
		default:
			return ReferenceDiagnosticsResult{}, identity.UnavailableError{}
		}
	}
	if err := ctx.Err(); err != nil {
		return ReferenceDiagnosticsResult{}, err
	}
	return ReferenceDiagnosticsResult{Summary: summary}, nil
}
