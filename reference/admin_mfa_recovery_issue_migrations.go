package reference

import (
	"context"
	"maps"
	"slices"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const adminMFARecoveryIssueApprovalHistory = "identity_mfa_admin_recovery_issue_approval"

// Run after the reset predecessor catalog, including when that predecessor is
// retained for Issue without enabling its reset operation. selected includes
// retained Issue history; omitting runtime issuance must not shorten a ledger.
func adminMFARecoveryIssueMigrationCatalog(ctx context.Context, catalog []migrationHistory, riskSchema string, selected bool) ([]migrationHistory, error) {
	if !selected {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_admin_mfa_recovery_issue_migrations"}
	if ctx == nil || len(catalog) == 0 {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// These are the reset owner's fixed allocations, not evidence that a reset
	// command committed. Only the native Issue operation establishes that fact.
	for _, predecessor := range []struct {
		namespace, name string
		version         migrations.Version
		owner           ModuleID
	}{
		{"identity_admin_mfa_reset_kernel", "identity_factor_reset_cascade_expand", 5400, "identity/postgres"},
		{"identity_admin_mfa_reset_kernel", "identity_factor_reset_cascade_validate", 5401, "identity/postgres"},
		{"identity_mfa_admin_reset_approval", "identity_mfa_admin_reset_approval_custody", 1, "identity/mfa/postgres"},
		{"identity_organization_kernel", "identity_request_key_expiry", 2300, "identity/postgres"},
	} {
		matches := 0
		histories := 0
		for _, h := range catalog {
			if h.namespace != predecessor.namespace {
				continue
			}
			histories++
			for _, step := range h.history {
				if step.Name() == predecessor.name && step.Version() == predecessor.version && h.owners[step.Version()] == predecessor.owner {
					matches++
				}
			}
		}
		if histories != 1 || matches != 1 {
			return nil, invalid
		}
	}
	// Shared delivery custody and protected counters must already come from
	// their real native owners. Do not construct another schema or risk store.
	counters := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: riskSchema, Version: 1000}, Version: 1001}, Version: 1002}, Version: 1003}
	counted, err := counters.Load(ctx)
	if err != nil {
		return nil, err
	}
	delivery, err := (deliverypg.MigrationSource{Base: kernel.MigrationSource{}, Version: 1250}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for _, expected := range append(counted, delivery[len(delivery)-1]) {
		if !adminMFARecoveryIssueContainsMigration(catalog, expected) {
			return nil, invalid
		}
	}
	result := slices.Clone(catalog)
	result, err = counterPreparationMigrationCatalog(ctx, result)
	if err != nil {
		return nil, err
	}
	// Reuse the established TOTP/management lockout allocation. Comparing the
	// exact owner migration rejects another schema under that same namespace.
	base := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: riskSchema, Version: 1}, Version: 2}, Version: 3}, Version: 4}
	lockouts, err := (riskpg.LockoutMigrationSource{Base: base, Version: 5}).Load(ctx)
	if err != nil {
		return nil, err
	}
	lockout := lockouts[len(lockouts)-1]
	lockoutIndex := slices.IndexFunc(result, func(h migrationHistory) bool { return h.namespace == "identity_risk_lockouts" })
	if lockoutIndex >= 0 {
		if !slices.Equal(result[lockoutIndex].history, []migrations.Migration{lockout}) || result[lockoutIndex].owners[5] != "identity/risk/postgres" {
			return nil, invalid
		}
		for i := lockoutIndex + 1; i < len(result); i++ {
			if result[i].namespace == "identity_risk_lockouts" {
				return nil, invalid
			}
		}
	} else {
		result = append(result, migrationHistory{namespace: "identity_risk_lockouts", history: []migrations.Migration{lockout},
			owners: map[migrations.Version]ModuleID{5: "identity/risk/postgres"},
			guards: []migrationGuard{{version: 5, schema: riskSchema, tables: []string{"counter_lockouts"}}}})
	}
	result, err = adminMFARecoveryIssueCapabilityCatalog(ctx, result)
	if err != nil {
		return nil, err
	}
	approval, err := (mfapg.AdminMFARecoveryIssueApprovalMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range result {
		if h.namespace == adminMFARecoveryIssueApprovalHistory {
			return nil, invalid
		}
	}
	return append(result, migrationHistory{namespace: adminMFARecoveryIssueApprovalHistory, history: approval,
		owners: map[migrations.Version]ModuleID{1: "identity/mfa/postgres"},
		guards: []migrationGuard{{version: 1, schema: "identity_mfa", tables: []string{"admin_recovery_issue_approvals"},
			functions: []string{"admin_recovery_issue_approval_immutable_v1"}}}}), nil
}

func adminMFARecoveryIssueContainsMigration(catalog []migrationHistory, expected migrations.Migration) bool {
	matches := 0
	for _, h := range catalog {
		for _, step := range h.history {
			if step == expected {
				matches++
			}
		}
	}
	return matches == 1
}

func adminMFARecoveryIssueCapabilityCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	invalid := identity.InvalidInputError{Field: "reference_admin_mfa_recovery_issue_capability_history"}
	full, err := (capabilitypg.AdminMFARecoverySupersessionMigrationSource{}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index := -1
	for i, h := range catalog {
		if h.namespace != "identity_capability" {
			continue
		}
		if index != -1 || len(h.history) == 0 || len(h.history) > len(full) || !slices.Equal(h.history, full[:len(h.history)]) {
			return nil, invalid
		}
		for _, step := range h.history {
			if h.owners[step.Version()] != "capability/postgres/identity" {
				return nil, invalid
			}
		}
		index = i
	}
	if index < 0 {
		return nil, invalid
	}
	result := slices.Clone(catalog)
	h := result[index]
	h.history, h.owners, h.guards = slices.Clone(full), maps.Clone(h.owners), slices.Clone(h.guards)
	if h.owners == nil {
		h.owners = make(map[migrations.Version]ModuleID)
	}
	for _, step := range full {
		h.owners[step.Version()] = "capability/postgres/identity"
	}
	// The native owner explicitly requires its complete 001–011 source on
	// this existing ledger, including nontransactional 008 and 011. Never split
	// the suffix into a new ledger or let Reference wrap it in a transaction.
	h.nativeOnly, h.nativeAfterReference = true, true
	if !slices.ContainsFunc(h.guards, func(guard migrationGuard) bool { return guard.version == 11 }) {
		h.guards = append(h.guards, migrationGuard{version: 11, schema: "public", tables: []string{"capability_admin_mfa_recovery_supersession_candidates"}})
	}
	result[index] = h
	return result, nil
}

// AdminMFARecoveryIssueCapabilityMigrations exposes the complete native source
// for the EXISTING identity_capability ledger. Apply the Reference transactional
// predecessors first, then this source through the native nontransactional
// runner, before Initialize. It does not execute or adopt existing objects.
func (s StoreSet) AdminMFARecoveryIssueCapabilityMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_admin_mfa_recovery_issue_capability_history"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || !f.composed || f.adminMFARecoveryIssue == nil && !f.retainAdminMFARecoveryIssueHistory {
		return nil, identity.UnavailableError{}
	}
	return capabilitypg.AdminMFARecoverySupersessionMigrationSource{}, nil
}
