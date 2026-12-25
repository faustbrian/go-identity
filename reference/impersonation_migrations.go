package reference

import (
	"context"

	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) impersonationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.impersonation == nil {
		return catalog, nil
	}
	// The required password/TOTP profile has already selected its common
	// counter, lockout and session predecessors in baseMigrationCatalog.
	var source migrations.Source = impersonationpg.SelfStopMigrationSource{}
	profile := s.state.features.impersonation
	if profile.direct {
		source = impersonationpg.DirectStartMigrationSource{}
	} else if profile.requiredApprovals > 1 {
		source = impersonationpg.ConfigurableQuorumLifecycleMigrationSource{}
	} else if profile.denial {
		source = impersonationpg.DenialMigrationSource{}
	}
	// User anonymization erases impersonation reasons, which needs the
	// reason-retention schema (v13). Every narrower profile is a prefix of that
	// one linear chain and runs unchanged on it, so select the whole chain.
	superset := s.state.features.userAnonymization != nil
	if superset {
		source = impersonationpg.ReasonRetentionMigrationSource{}
	}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := make(map[migrations.Version]ModuleID, len(steps))
	for _, step := range steps {
		owners[step.Version()] = "identity/impersonation/postgres"
	}
	history := migrationHistory{
		namespace: "identity_impersonation",
		history:   steps,
		owners:    owners,
		guards: []migrationGuard{
			{version: 1, schema: "identity_impersonation", tables: []string{"grants", "approvals"}, functions: []string{"preserve_request", "preserve_approval"}},
			{version: 2, schema: "identity_impersonation", tables: []string{"active_grants"}, functions: []string{"preserve_activation"}},
			{version: 3, schema: "identity_impersonation", tables: []string{"revocations"}, functions: []string{"preserve_revocation"}},
			{version: 4, schema: "identity_impersonation", functions: []string{"reject_revoked_approval"}},
			{version: 5, schema: "identity_impersonation", functions: []string{"reject_revoked_activation", "revocation_ready"}},
			{version: 6, schema: "identity_impersonation", tables: []string{"stop_proofs", "stops"}, functions: []string{"preserve_stop_proof", "preserve_stop"}},
		},
	}
	if profile.denial || superset {
		// Native v8 replaces v4's existing approval fence in place; its
		// presence cannot distinguish an unmanaged suffix from the v1-v6 prefix.
		history.guards = append(history.guards,
			migrationGuard{version: 7, schema: "identity_impersonation", tables: []string{"denials"}, functions: []string{"preserve_denial"}},
			migrationGuard{version: 9, schema: "identity_impersonation", functions: []string{"reject_denied_revocation", "denial_ready"}},
		)
	}
	if profile.direct || profile.requiredApprovals > 1 || superset {
		lifecycleConstraints := []string{
			"denials.denials_quorum_before_version_check", "denials.denials_quorum_after_version_check",
			"revocations.revocations_quorum_before_version_check",
		}
		// v12 replaces the earlier active-state constraint on the same table.
		if !profile.direct && !superset {
			lifecycleConstraints = append(lifecycleConstraints, "active_grants.active_grants_quorum_state_check")
		}
		history.guards = append(history.guards,
			migrationGuard{version: 10, schema: "identity_impersonation", columns: []string{
				"grants.required_approvals", "approvals.request_version",
			}},
			migrationGuard{version: 11, schema: "identity_impersonation", constraints: lifecycleConstraints},
		)
	}
	if profile.direct || superset {
		history.guards = append(history.guards, migrationGuard{version: 12, schema: "identity_impersonation",
			constraints: []string{"grants.grants_direct_state_check", "grants.grants_intent_expiry_check", "active_grants.active_grants_reviewer_state_check"},
			functions:   []string{"bind_direct_activation", "reject_direct_approval", "retain_direct_intent"},
		})
	}
	if superset {
		history.guards = append(history.guards, migrationGuard{version: 13, schema: "identity_impersonation",
			tables: []string{"reason_erasures"}, functions: []string{"is_reason_erasure", "reject_empty_reason_insert", "preserve_reason_record"}})
	}
	catalog = append(catalog, history)
	if !profile.inventorySearch {
		return catalog, nil
	}
	steps, err = (impersonationpg.GrantInventorySearchMigrationSource{}).LoadOffline(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_impersonation_inventory_search",
		history:   steps,
		owners:    map[migrations.Version]ModuleID{1: "identity/impersonation/postgres", 2: "identity/impersonation/postgres"},
		guards: []migrationGuard{
			{version: 1, schema: "identity_impersonation", tables: []string{"grant_inventory_by_actor"}},
			{version: 2, schema: "identity_impersonation", tables: []string{"grant_inventory_by_target"}},
		},
	}), nil
}
