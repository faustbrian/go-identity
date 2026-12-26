package reference

import (
	"context"
	"slices"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func organizationCredentialAuthorityMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	const namespace = "identity_organization_credential_authority"
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace }) {
		return catalog, nil
	}
	steps, err := (organizationpg.CredentialAuthorityMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: namespace, history: steps, owners: map[migrations.Version]ModuleID{1: "organization/postgres"},
		guards: []migrationGuard{{version: 1, schema: "organization", columns: []string{"organizations.credential_version"}, functions: []string{"enforce_credential_epoch_transition"}}}}), nil
}

func organizationBaseMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_organization", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.MigrationSource{Version: 1}, migrationGuard{version: 1, schema: "organization", tables: []string{"organizations", "memberships", "command_effects", "tenant_locks"}}); err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.OperationLookupTransactionalMigrationSource{Version: 2}, migrationGuard{version: 2, schema: "organization", tables: []string{"organization_repeat_removal"}}); err != nil {
		return migrationHistory{}, err
	}
	return history, nil
}

// Team readers and writers use the same forward history. Enabling either
// after organization lifecycle or invitations cannot insert into their prefix.
func organizationTeamMigrationHistory(ctx context.Context, lifecycle bool) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_organization_teams", owners: map[migrations.Version]ModuleID{}}
	for _, step := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{organizationpg.TeamMigrationSource{Version: 1}, migrationGuard{version: 1, schema: "organization", tables: []string{"teams", "team_memberships", "organization_team_mine"}}},
		{organizationpg.TeamMemberOperationLookupMigrationSource{Version: 2}, migrationGuard{version: 2, schema: "organization", columns: []string{"command_effects.remove_team_id", "command_effects.remove_team_version", "command_effects.remove_org_member_version", "command_effects.remove_membership_version"}, tables: []string{"organization_repeat_team_member_removal"}, constraints: []string{"command_effects.organization_team_member_removal_scope"}}},
		{organizationpg.TeamLifecycleMigrationSource{Version: 3}, migrationGuard{version: 3, schema: "organization", tables: []string{"team_identities"}, functions: []string{"guard_team_identity_insert"}, constraints: []string{"teams.organization_team_identity", "team_memberships.organization_team_member_identity"}}},
		{organizationpg.TeamDeleteOperationLookupMigrationSource{Version: 4}, migrationGuard{version: 4, schema: "organization", columns: []string{"command_effects.delete_team_id", "command_effects.delete_team_version"}, tables: []string{"organization_repeat_team_delete"}, constraints: []string{"command_effects.organization_team_delete_operation_scope"}}},
	} {
		if !lifecycle && step.guard.version > 2 {
			break
		}
		if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", step.source, step.guard); err != nil {
			return migrationHistory{}, err
		}
	}
	return history, nil
}

func (s StoreSet) organizationRequestKeyExpiryHistory(ctx context.Context) (migrationHistory, error) {
	const version migrations.Version = 2300
	steps, err := (kernel.RequestKeyExpiryMigrationSource{Base: s.MigrationSource(), Version: version}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	return migrationHistory{namespace: "identity_organization_kernel", history: steps[len(steps)-1:], owners: map[migrations.Version]ModuleID{version: "identity/postgres"}, guards: []migrationGuard{{version: version, schema: "identity", columns: []string{"identity_command_id_claims.request_key_expiry_fingerprint"}, functions: []string{"request_key_expiry_immutable"}, constraints: []string{"identity_command_id_claims.identity_request_key_expiry_shape"}}}}, nil
}

// New selections append independent native histories; installed baseline, risk
// and session prefixes are unchanged. Invitation suffixes follow membership's
// repeat-removal index so enabling invitations later cannot insert old steps.
func (s StoreSet) organizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil {
		return catalog, nil
	}
	if s.state.features.organization == nil {
		if s.state.features.ssoBreakGlassIssue != nil || s.state.features.httpSSOBreakGlassConsume != nil {
			expiry, err := s.organizationRequestKeyExpiryHistory(ctx)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, expiry)
		}
		mfa := s.state.features.httpOrganizationMFAReads
		if mfa == nil && s.state.features.httpOrganizationCookieReads == nil {
			return catalog, nil
		}
		history, err := organizationBaseMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
		if mfa != nil && mfa.profile == organizationMFATeamList {
			teams, err := organizationTeamMigrationHistory(ctx, mfa.teamLifecycle)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, teams)
		}
		return catalog, nil
	}
	var err error
	catalog, err = s.organizationActionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = counterPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_risk_lockouts" }) {
		schema := s.state.config.Schema
		base := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: schema, Version: 1}, Version: 2}, Version: 3}, Version: 4}
		steps, err := (riskpg.LockoutMigrationSource{Base: base, Version: 5}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_risk_lockouts", history: steps[len(steps)-1:], owners: map[migrations.Version]ModuleID{5: "identity/risk/postgres"}, guards: []migrationGuard{{version: 5, schema: schema, tables: []string{"counter_lockouts"}}}})
	}
	expiry, err := s.organizationRequestKeyExpiryHistory(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, expiry)
	history, err := organizationBaseMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	appendNative := func(source migrations.Source, guard migrationGuard) error {
		steps, err := source.Load(ctx)
		if err != nil {
			return err
		}
		for _, step := range steps {
			history.owners[step.Version()] = "organization/postgres"
		}
		history.history = append(history.history, steps...)
		history.guards = append(history.guards, guard)
		return nil
	}
	if s.state.features.organization.invitations != nil || s.state.features.organization.lifecycle != nil {
		// Lifecycle's native migration changes invitation cancellation constraints.
		// Reserve their complete physical prefix even if invitation workflows are
		// off, so later invitation selection cannot overwrite that constraint.
		// Invitations own issuance and consumption even without signup, reset
		// or another capability workflow. Reuse their native physical history.
		if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_capability" }) {
			source, err := migrations.NewFSSource(ownedMigrationFiles{capabilitypg.Migrations()}, ".")
			if err != nil {
				return nil, err
			}
			steps, err := source.Load(ctx)
			if err != nil {
				return nil, err
			}
			capabilities := migrationHistory{namespace: "identity_capability", history: steps, owners: make(map[migrations.Version]ModuleID), guards: []migrationGuard{{version: 1, schema: "public", tables: []string{"capability_identity_one_use"}}}}
			for _, step := range steps {
				capabilities.owners[step.Version()] = "capability/postgres/identity"
			}
			catalog = append(catalog, capabilities)
		}
		if err := appendNative(organizationpg.InvitationMigrationSource{Version: 3}, migrationGuard{version: 3, schema: "organization", tables: []string{"invitations"}, columns: []string{"command_effects.invitation_id"}}); err != nil {
			return nil, err
		}
		if err := appendNative(organizationpg.InvitationCapabilityMigrationSource{Version: 4}, migrationGuard{version: 4, schema: "organization", columns: []string{"invitations.capability_envelope", "invitations.capability_replay_key_version"}}); err != nil {
			return nil, err
		}
		if err := appendNative(organizationpg.InvitationRecipientIndexTransactionalMigrationSource{Version: 5}, migrationGuard{version: 5, schema: "organization", tables: []string{"organization_invitation_recipient_page"}}); err != nil {
			return nil, err
		}
		// Keep the installed five-step prefix unchanged. Resend's native
		// lifecycle extends cancellation/rejection/expiry in that order; these
		// suffixes own the existing table constraints, not another workflow.
		for _, suffix := range []struct {
			source migrations.Source
			guard  migrationGuard
		}{
			{organizationpg.InvitationCancellationMigrationSource{Version: 6}, migrationGuard{version: 6, schema: "organization", columns: []string{"invitations.cancelled_at"}}},
			{organizationpg.InvitationRejectionMigrationSource{Version: 7}, migrationGuard{version: 7, schema: "organization", columns: []string{"invitations.rejected_at"}}},
			{organizationpg.InvitationExpiryMigrationSource{Version: 8}, migrationGuard{version: 8, schema: "organization", columns: []string{"invitations.expired_at", "invitations.expiry_reason"}}},
			{organizationpg.InvitationResendMigrationSource{Version: 9}, migrationGuard{version: 9, schema: "organization", columns: []string{"invitations.issued_version", "command_effects.delivery_effect_id"}, constraints: []string{"invitations.invitations_lifecycle", "command_effects.organization_resend_delivery_scope"}}},
			{organizationpg.InvitationCancelOperationMigrationSource{Version: 10}, migrationGuard{version: 10, schema: "organization", columns: []string{"command_effects.cancel_organization_version"}, tables: []string{"organization_repeat_invitation_cancel"}, constraints: []string{"command_effects.organization_cancel_operation_scope"}}},
			{organizationpg.InvitationRejectOperationMigrationSource{Version: 11}, migrationGuard{version: 11, schema: "organization", columns: []string{"command_effects.reject_organization_version"}, tables: []string{"organization_repeat_invitation_reject"}, constraints: []string{"command_effects.organization_reject_operation_scope"}}},
			{organizationpg.InvitationExpireOperationMigrationSource{Version: 12}, migrationGuard{version: 12, schema: "organization", columns: []string{"command_effects.expire_organization_version", "command_effects.expire_reason"}, tables: []string{"organization_repeat_invitation_expire"}, constraints: []string{"command_effects.organization_expire_operation_scope"}}},
		} {
			if err := appendNative(suffix.source, suffix.guard); err != nil {
				return nil, err
			}
		}
	}
	if s.state.features.organization.lifecycle != nil {
		if err := appendNative(organizationpg.LifecycleMigrationSource{Version: 13}, migrationGuard{version: 13, schema: "organization", columns: []string{"organizations.lifecycle_reason", "organizations.lifecycle_changed_at"}, constraints: []string{"organizations.organization_lifecycle_metadata"}}); err != nil {
			return nil, err
		}
	}
	// A separate native lookup history lets deployments enable invitations
	// later without inserting their versions3..12 into an applied prefix.
	leaveSteps, err := (organizationpg.LeaveOperationLookupTransactionalMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	leave := migrationHistory{namespace: "identity_organization_leave", history: leaveSteps, owners: map[migrations.Version]ModuleID{1: "organization/postgres"}, guards: []migrationGuard{{version: 1, schema: "organization", tables: []string{"organization_repeat_leave"}}}}
	catalog = append(catalog, history, leave)
	if s.state.features.organization.deletion != nil {
		deletion, err := organizationDeletionMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, deletion)
		// The session consumer cites the organization credential epoch.
		if catalog, err = organizationCredentialAuthorityMigrationCatalog(ctx, catalog); err != nil {
			return nil, err
		}
		if catalog, err = s.organizationDeletionSessionMigrationCatalog(ctx, catalog); err != nil {
			return nil, err
		}
		if catalog, err = s.organizationDeletionOAuthMigrationCatalog(ctx, catalog); err != nil {
			return nil, err
		}
		if catalog, err = s.organizationDeletionDeliveryMigrationCatalog(ctx, catalog); err != nil {
			return nil, err
		}
	}
	if s.state.features.organization.teams {
		history, err := organizationTeamMigrationHistory(ctx, s.state.features.organization.teamLifecycle)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	catalog, err = s.organizationRoleMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.organizationFieldsMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	return s.organizationTeamFieldsMigrationCatalog(ctx, catalog)
}

// organizationDeletionMigrationHistory keeps the legal hold, the deletion
// cascade, the plan index and the closure in their own history after the
// lifecycle step, so selecting deletion later inserts nothing into an applied
// prefix. The closure appends as step 6 and the frozen manifest and waivers as
// step 7 to an already applied history.
func organizationDeletionMigrationHistory(ctx context.Context) (migrationHistory, error) {
	h := migrationHistory{namespace: "identity_organization_deletion", owners: map[migrations.Version]ModuleID{}}
	for _, step := range []struct {
		source migrations.Source
		guards []migrationGuard
	}{
		{organizationpg.OrganizationHoldMigrationSource{AddVersion: 1, ValidateVersion: 2}, []migrationGuard{
			{version: 1, schema: "organization", columns: []string{"organizations.deletion_legal_hold", "organizations.deletion_legal_hold_version"}, functions: []string{"guard_legal_hold_authority"}, constraints: []string{"organizations.organization_legal_hold_shape"}},
			{version: 2, schema: "organization"},
		}},
		{organizationpg.DeletionCascadeMigrationSource{Version: 3}, []migrationGuard{{version: 3, schema: "organization", tables: []string{"deletion_cascades"}, functions: []string{"guard_deletion_cascade"}}}},
		{organizationpg.DeletionPlanIndexTransactionalMigrationSource{Version: 4, LookupVersion: 5}, []migrationGuard{
			{version: 4, schema: "organization", tables: []string{"deletion_plans"}, functions: []string{"guard_deletion_plan"}},
			{version: 5, schema: "organization", tables: []string{"organization_deletion_plan_lookup"}},
		}},
		{organizationpg.DeletionClosureMigrationSource{Version: 6}, []migrationGuard{{version: 6, schema: "organization", tables: []string{"deletion_acknowledgements", "deletion_closures"}, functions: []string{"guard_deletion_closure", "guard_deletion_acknowledgement", "guard_deleted_organization"}}}},
		{organizationpg.DeletionManifestMigrationSource{Version: 7}, []migrationGuard{{version: 7, schema: "organization", tables: []string{"deletion_cascade_consumers", "deletion_waivers"}, functions: []string{"guard_deletion_manifest"}}}},
		{organizationpg.DeletionAdmissionBindingMigrationSource{Version: 8}, []migrationGuard{{version: 8, schema: "organization", tables: []string{"deletion_admission_bindings"}, functions: []string{"guard_deletion_admission_binding"}}}},
	} {
		steps, err := step.source.Load(ctx)
		if err != nil {
			return migrationHistory{}, err
		}
		for _, m := range steps {
			h.history = append(h.history, m)
			h.owners[m.Version()] = "organization/postgres"
		}
		h.guards = append(h.guards, step.guards...)
	}
	return h, nil
}
