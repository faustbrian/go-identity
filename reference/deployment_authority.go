package reference

import (
	"context"
	"slices"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const globalAuthorityAdvanceHistory = "identity_global_authority"

// DeploymentAuthority exposes the selected native platform command. Pass only
// trusted authenticated operator context, never a tenant session or transport
// body. An acknowledged advance establishes the new primary epoch and pending
// cleanup; it does not complete asynchronous cleanup or issuer-key rotation.
type DeploymentAuthority interface {
	Advance(context.Context, kernel.GlobalAuthorityAdvanceRequest) (identity.CommandResult, error)
	Recover(context.Context, identity.CommandID, authorization.DecisionContext) (identity.CommandResult, error)
}

type composedDeploymentAuthority struct{ state *storeState }

// GlobalAuthorityAdvance returns the private Go handle when explicitly
// selected. Each call observes initialization and shutdown; no HTTP route,
// operator credential or tenant data is exposed by this selection.
func (f FeatureSet) GlobalAuthorityAdvance() (DeploymentAuthority, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.globalAuthorityAdvance == nil {
		return nil, identity.UnavailableError{}
	}
	return composedDeploymentAuthority{state: f.state}, nil
}

func (a composedDeploymentAuthority) Advance(ctx context.Context, req kernel.GlobalAuthorityAdvanceRequest) (identity.CommandResult, error) {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return a.state.features.globalAuthorityAdvance.Advance(work, req)
}

func (a composedDeploymentAuthority) Recover(ctx context.Context, id identity.CommandID, caller authorization.DecisionContext) (identity.CommandResult, error) {
	work, done, err := a.state.enterFeature(ctx, true)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return a.state.features.globalAuthorityAdvance.Recover(work, id, caller)
}

func validateGlobalAuthorityAdvanceSelection(c StoreConfiguration) error {
	if c.GlobalAuthorityAdvance == nil && !c.RetainGlobalAuthorityAdvanceHistory {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_deployment_authority"}
	if c.OTP == nil || c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return invalid
	}
	if n := c.GlobalAuthorityAdvance; n != nil &&
		(n.GlobalAuthorityID == "" || n.GlobalAuthorityID != c.OTP.Store.GlobalAuthorityID || slices.Contains(c.OTP.BootstrapTenantIDs, n.ControlPlaneTenantID)) {
		return invalid
	}
	return nil
}

func composeGlobalAuthorityAdvance(c StoreConfiguration, d ReferenceDependencies) (*kernel.GlobalAuthorityAdvanceService, error) {
	if c.GlobalAuthorityAdvance == nil {
		return nil, nil
	}
	// Borrow the deployment's journal fingerprint custody and time bounds. The
	// native service selects its independent platform policy; tenant policy is
	// not a fallback. There is still just one primary journal and transaction.
	config := c.OTP.Coordinator
	config.AdmissionPolicy, config.QueryPolicy, config.FinalAuthentication = nil, nil, nil
	repo, err := kernel.NewRepository(d.PostgreSQL, kernel.Config{MaximumDuration: config.MaximumDuration})
	if err != nil {
		return nil, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audits, outbox})
	if err != nil {
		return nil, err
	}
	coordinator, err := kernel.NewCoordinator(d.PostgreSQL, registry, config)
	if err != nil {
		return nil, err
	}
	return kernel.NewGlobalAuthorityAdvanceService(coordinator, repo, *c.GlobalAuthorityAdvance)
}

func (s StoreSet) globalAuthorityAdvanceMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || !s.state.features.retainGlobalAuthorityAdvanceHistory {
		return catalog, nil
	}
	// Keep a separate ledger from optional shared-kernel extensions so the
	// profile can be enabled on an installed graph without editing its history.
	const version = 1500
	steps, err := (kernel.GlobalAuthorityCascadeMigrationSource{Base: kernel.MigrationSource{}, Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history := steps[len(steps)-1:]
	owners := map[migrations.Version]ModuleID{version: "identity/postgres"}
	guards := []migrationGuard{{version: version, schema: "identity", tables: []string{"global_authority_cascades", "global_authority_consumers"}}}
	if s.state.features.oneTap != nil {
		// Composing One Tap with the cascade composes its consumer: widen the
		// acknowledgement shape through the risk arm, which the One Tap arm
		// must follow, so a cascade can never stay pending on One Tap.
		shapes, err := oneTapGlobalConsumerMigrations(ctx, version+1)
		if err != nil {
			return nil, err
		}
		history = append(history, shapes...)
		for _, step := range shapes {
			owners[step.Version()] = "identity/postgres"
		}
		guards = append(guards, migrationGuard{version: shapes[len(shapes)-1].Version(), schema: "identity", constraints: []string{"global_authority_consumers.global_consumer_ack_shape_v3"}})
	}
	return append(catalog, migrationHistory{namespace: globalAuthorityAdvanceHistory, history: history, owners: owners, guards: guards}), nil
}

func (s StoreSet) checkGlobalAuthorityAdvanceStartup(ctx context.Context) error {
	status, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "authorization/postgres"}})
	if err != nil {
		return err
	}
	for _, owner := range status.Statuses {
		if owner.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	history, err := s.globalAuthorityAdvanceMigrationCatalog(ctx, nil)
	if err != nil {
		return err
	}
	present, err := readinessSchemaPresent(ctx, s.state, history)
	if err != nil || !present {
		return identity.UnavailableError{}
	}
	return nil
}
