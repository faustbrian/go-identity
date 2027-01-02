package reference

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskvalkey "github.com/faustbrian/go-identity/risk/valkey"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Only successful native recovery creates this immutable original-journal
// connection. Publication/invalidation share storeState.mu with the counter owner.
// Pointer identity detects replacement while a probe is outside the graph lock.
type velocityHealth struct {
	check          func(context.Context) error
	recoverPending func(context.Context, risk.CounterCommand) (risk.CounterResult, error)
	// checkpoint observes the activated pair for one global cascade; it is
	// read-only and never refreshes the activation.
	checkpoint func(context.Context, identity.CascadeID) (riskvalkey.GlobalCompromiseCheckpoint, error)
}

// topologyChecker is the velocity owner's topology probe.
type topologyChecker interface {
	CheckTopology(context.Context) error
}

// velocityTopologyReady probes a native velocity endpoint; durable admission
// has no native endpoint to probe.
func velocityTopologyReady(ctx context.Context, native topologyChecker, durable bool) bool {
	return durable || native.CheckTopology(ctx) == nil
}

type readinessTenant struct {
	tenant *tenantRecovery
	health *velocityHealth
}

func (s *Server) readiness(ctx context.Context) Readiness {
	deny := func(code ReadinessCode) Readiness { return Readiness{Failures: []ReadinessCode{code}} }
	if s == nil || s.state == nil || ctx == nil || ctx.Err() != nil {
		return deny("server_unavailable")
	}
	state := s.state
	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		return deny("server_unavailable")
	}
	if state.features == nil || !state.features.ready || state.features.initializing {
		state.mu.Unlock()
		return deny("not_initialized")
	}
	if len(state.tenants) == 0 {
		state.mu.Unlock()
		return deny("native_unavailable")
	}
	native, durable := state.native, state.durable
	selected := make([]readinessTenant, 0, len(state.tenants))
	for _, tenant := range state.tenants {
		if tenant.busy || tenant.counter == nil || tenant.health == nil || tenant.health.check == nil {
			state.mu.Unlock()
			return deny("native_unavailable")
		}
		selected = append(selected, readinessTenant{tenant, tenant.health})
	}
	if state.active == 0 {
		state.drained = make(chan struct{})
	}
	state.active++
	state.mu.Unlock()
	bounded, cancel := context.WithTimeout(ctx, s.budget)
	stop := context.AfterFunc(state.lifetime, cancel)
	defer func() {
		stop()
		cancel()
		state.mu.Lock()
		state.active--
		if state.active == 0 {
			close(state.drained)
		}
		state.mu.Unlock()
	}()

	// The velocity endpoint must still match its topology profile. The probe
	// is bounded and its result reused briefly, so polling cannot storm it.
	if !velocityTopologyReady(bounded, native, durable) {
		return deny("velocity_topology")
	}
	// All selected native histories participate, including independent owner
	// ledgers. Discovery reads compatibility; it never applies or repairs them.
	stores := StoreSet{state: state}
	catalog, err := stores.migrationCatalog(bounded)
	if err != nil {
		return deny(catalogReadinessFailure(err))
	}
	// A selected evidence purge names its missing age index before the
	// generic ledger and catalog checks would report it anonymously.
	if reason, ok := apiKeyCommandEvidenceReadiness(bounded, state); !ok {
		return deny(reason)
	}
	unique := make(map[ModuleID]bool)
	for _, history := range catalog {
		for _, owner := range history.owners {
			unique[owner] = true
		}
	}
	modules := make([]ModuleID, 0, len(unique))
	for owner := range unique {
		modules = append(modules, owner)
	}
	slices.Sort(modules)
	status, err := stores.ReferenceMigrationCheck(bounded, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(status.Statuses) != len(modules) {
		return deny("schema_unavailable")
	}
	for _, owner := range status.Statuses {
		if owner.Compatibility != MigrationCompatible {
			return deny("schema_incompatible")
		}
	}
	// Ledger compatibility is not live catalog presence: migration discovery's
	// collision guards intentionally check only unapplied steps. Readiness also
	// requires the selected owners' expected objects to remain present.
	present, err := readinessSchemaPresent(bounded, state, catalog)
	if err != nil {
		return deny("schema_unavailable")
	}
	if !present {
		return deny("schema_incompatible")
	}
	// The MFA clock lead's replacement CHECK must be the one it installed; a
	// replaced pair is a schema fault that stops startup.
	if reason, ok := requireMFAClockLeadSessionSchema(bounded, state, catalog); !ok {
		return deny(reason)
	}
	if err := stores.requireDirectorySourcePassGroupWithdrawalSchema(bounded); err != nil {
		return deny("schema_unavailable")
	}
	if issuer := state.features.oauthConfidentialOIDC; issuer != nil {
		if err := issuer.registration.checkReadiness(bounded); err != nil {
			return deny("native_unavailable")
		}
		if issuer.accessCustody != nil && issuer.accessCustody.check(bounded) != nil {
			return deny("access_signing_custody")
		}
	}
	if err := stores.requireOAuthFirstPasswordPreparationGuard(bounded); err != nil {
		return deny("schema_unavailable")
	}
	// Continuation readers and completion fences need the kernel terminal and
	// preparation command columns.
	if composesContinuationOwner(state.features) {
		if err := mfapg.RequireContinuationKernelSchema(bounded, state.pool); err != nil {
			if errors.As(err, new(mfapg.ContinuationKernelSchemaError)) {
				return deny("schema_incompatible")
			}
			return deny("schema_unavailable")
		}
	}
	// OAuth MFA continues signins into continuations and sessions that only
	// the installed OAuth origin and session record branches admit.
	if social := state.features.socialOAuth; social != nil && social.signin != nil && social.signin.totp != nil {
		for _, err := range []error{social.signin.complete.CheckMFAReadiness(bounded), sessionpg.RequireOAuthMFASessionSchema(bounded, state.pool, social.signin.sessionSchema), sessionpg.RequireOAuthMFAIssuanceSchema(bounded, state.pool, social.signin.sessionSchema)} {
			if code := oauthMFASchemaReadiness(err); code != "" {
				return deny(code)
			}
		}
		// The successor guard proves only that the OAuth origin is admitted;
		// the same CHECK must still admit every other selected origin.
		admits, err := requireOAuthContinuationPurposes(bounded, state, catalog)
		if err != nil {
			return deny("schema_unavailable")
		}
		if !admits {
			return deny("schema_incompatible")
		}
	}
	if state.features.ssoProviderDeletionSession != nil {
		if err := stores.requireSSOProviderDeletionSessionIndex(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if state.features.ssoProviderDeletionAudit != nil {
		if err := stores.requireSSOProviderDeletionAuditStorage(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if state.features.ssoProviderDeletionOIDCCredential != nil {
		if err := stores.requireSSOProviderDeletionOIDCCredentialStorage(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if state.features.ssoDeletionFinalizationHistory {
		if err := stores.requireSSOProviderDeletionFinalizationStorage(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if state.features.ssoProviderDeletionOrganization != nil {
		if err := stores.requireSSOProviderDeletionOrganizationIndex(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if err := stores.requireSCIMDeletionStorage(bounded); err != nil {
		return deny("schema_unavailable")
	}
	if owner := state.features.userAnonymization; owner != nil && owner.impersonationReasons != nil {
		if err := owner.impersonationReasons.CheckSchema(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if owner := state.features.userAnonymization; owner != nil && owner.localePreferences != nil {
		if err := stores.requireUserAnonymizationLocalePreferenceStorage(bounded); err != nil {
			return deny("schema_unavailable")
		}
	}
	if owner := state.features.userAnonymization; owner != nil && owner.ownerApplicationsComposed() {
		var narrowed identity.ForbiddenError
		if err := kernel.RequireUserAnonymizeConsumerOwners(bounded, state.pool); errors.As(err, &narrowed) {
			return deny("schema_incompatible")
		} else if err != nil {
			return deny("schema_unavailable")
		}
	}
	if owner := state.features.userAnonymization; owner != nil {
		var storage UserAnonymizationOwnerStorageError
		if err := stores.requireLaneOwnerStorage(bounded, owner); errors.As(err, &storage) {
			return deny("schema_incompatible")
		} else if err != nil {
			return deny("schema_unavailable")
		}
		var mismatch userAnonymizationSettlementStorageMismatch
		if err := stores.requireUserAnonymizationSettlementStorage(bounded); errors.As(err, &mismatch) {
			return deny("schema_incompatible")
		} else if err != nil {
			return deny("schema_unavailable")
		}
	}
	if state.features.retainResetDeclarations {
		var lost identity.ForbiddenError
		// The named code means retention is not live: the declaration column
		// is missing, a reset output step ran after the last widening copy
		// (which the catalog order is meant to prevent), or bytea does not
		// read as hex.
		if err := kernel.RequireResetCompletionDeclarationRetention(bounded, state.pool); errors.As(err, &lost) {
			return deny("reset_declaration_retention_lost")
		} else if err != nil {
			return deny("schema_unavailable")
		}
	}
	if owner := state.features.userAnonymization; owner != nil && owner.eraseExpiredRequestInputs {
		var lost identity.ForbiddenError
		if err := kernel.RequireRequestKeyExpiryInputErasure(bounded, state.pool); errors.As(err, &lost) {
			return deny("schema_incompatible")
		} else if err != nil {
			return deny("schema_unavailable")
		}
	}
	if owner := state.features.userAnonymization; owner != nil && owner.eraseAbortedPreparations {
		var lost identity.ForbiddenError
		if err := kernel.RequireAbortedPasswordPreparationErasure(bounded, state.pool); errors.As(err, &lost) {
			return deny("schema_incompatible")
		} else if err != nil {
			return deny("schema_unavailable")
		}
	}
	if owner := state.features.userAnonymization; owner != nil && owner.queuedDelivery != nil {
		if err := stores.requireUserAnonymizationQueuedDeliveryStorage(bounded); err != nil {
			return deny("schema_unavailable")
		}
		if owner.expiredDeliveryEnabled {
			if err := stores.requireUserAnonymizationExpiredDeliveryStorage(bounded); err != nil {
				return deny("schema_unavailable")
			}
		}
	}
	if owner := state.features.oauthWorkload; owner != nil {
		if err := owner.check(bounded); err != nil {
			return deny("native_unavailable")
		}
		if owner.accessCustody != nil && owner.accessCustody.check(bounded) != nil {
			return deny("access_signing_custody")
		}
	}
	if owner := state.features.oauthDevice; owner != nil {
		if err := owner.check(bounded); err != nil {
			return deny("native_unavailable")
		}
		if owner.accessCustody != nil && owner.accessCustody.check(bounded) != nil {
			return deny("access_signing_custody")
		}
	}
	if owner := state.features.oauthUserAPIKey; owner != nil {
		if err := owner.check(bounded); err != nil {
			return deny("native_unavailable")
		}
		if owner.accessCustody != nil && owner.accessCustody.check(bounded) != nil {
			return deny("access_signing_custody")
		}
	}
	if owner := state.features.oauthOrganizationAPIKey; owner != nil {
		if err := owner.check(bounded); err != nil {
			return deny("native_unavailable")
		}
		if owner.accessCustody != nil && owner.accessCustody.check(bounded) != nil {
			return deny("access_signing_custody")
		}
	}
	if owner := state.features.auditRetentionDeletion; owner != nil {
		if err := owner.check(bounded); err != nil {
			return deny("native_unavailable")
		}
	}
	if state.features.auditInvestigation.needsRecovery() {
		return deny("audit_reconciliation_required")
	}
	for _, tenant := range selected {
		if err := tenant.health.check(bounded); err != nil {
			return deny("native_unavailable")
		}
	}
	// Optional dependencies degrade without blocking: the durable counter
	// prune is correct without its concurrent indexes, only slower.
	var degraded []DegradationCode
	if !durable {
		present, err := velocitySchemaTablePresent(bounded, state, "velocity_prune_watermarks")
		if err != nil {
			return deny("schema_unavailable")
		}
		if !present {
			degraded = append(degraded, "velocity_prune_watermark_missing")
		}
		audited, err := velocitySchemaTablePresent(bounded, state, "velocity_retirements")
		if err != nil {
			return deny("schema_unavailable")
		}
		// With only the watermark step the prune fails for any tenant holding
		// an aged unresolved attempt, which also stalls the identity/risk
		// anonymization wait. The audit step ships with this rollout.
		if present && !audited {
			return deny("schema_incompatible")
		}
	}
	if durable {
		present, err := durableCounterPruneIndexesPresent(bounded, state)
		if err != nil {
			return deny("schema_unavailable")
		}
		if !present {
			degraded = append(degraded, "durable_counter_prune_index_missing")
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if bounded.Err() != nil || state.closed || !state.features.ready || state.features.initializing {
		return deny("server_unavailable")
	}
	for _, tenant := range selected {
		if tenant.tenant.busy || tenant.tenant.health != tenant.health || tenant.tenant.counter == nil {
			return deny("native_unavailable")
		}
	}
	// A chain without the opt-in Password owner application serves, but no
	// cascade can settle: identity/password is frozen into every cascade.
	if owner := state.features.userAnonymization; owner != nil && owner.passwordOwnerApplicationMissing() {
		degraded = append(degraded, "password_owner_application_missing")
	}
	return Readiness{Ready: true, Degraded: degraded}
}

// velocitySchemaTablePresent reports whether a velocity prune history table
// exists in the velocity schema.
func velocitySchemaTablePresent(ctx context.Context, state *storeState, table string) (bool, error) {
	var present bool
	err := state.pool.Raw().QueryRow(ctx, `SELECT pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.'||pg_catalog.quote_ident($2)) IS NOT NULL`, state.config.Schema, table).Scan(&present)
	return present, err
}

// durableCounterPruneIndexesPresent reports whether both valid durable prune
// indexes exist in the durable admission schema.
func durableCounterPruneIndexesPresent(ctx context.Context, state *storeState) (bool, error) {
	var present bool
	err := state.pool.Raw().QueryRow(ctx, `SELECT count(*)=2 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname=$1 AND c.relname IN('risk_durable_attempt_age','risk_durable_window_expiry') AND i.indisvalid`, state.config.Schema).Scan(&present)
	return present, err
}

// catalogReadinessFailure classifies a failed catalog composition. A catalog
// configuration error is a composition fault that no later probe can clear,
// so it is incompatible, never merely unavailable.
func catalogReadinessFailure(err error) ReadinessCode {
	if errors.As(err, new(identity.InvalidInputError)) {
		return "schema_incompatible"
	}
	return "schema_unavailable"
}

func readinessSchemaPresent(ctx context.Context, state *storeState, catalog []migrationHistory) (bool, error) {
	schemas, tables, roles, columns, functions, constraints, triggers := []string{}, []string{}, []string{}, []string{}, []string{}, []string{}, []string{}
	trustedDeviceSchema := trustedDeviceUseCatalogSchema(catalog)
	clockLeadSchema := mfaClockLeadCatalogSchema(catalog)
	socialMFASchema := socialMFACatalogSchema(catalog)
	// A previously applied Bulk suffix keeps the alias CHECK's monotonic
	// replacement even after the HTTP feature is disabled. Never require the
	// removed predecessor or a schema rollback to disable routes.
	bulkAlias := slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimBulkAliasHistory })
	if !bulkAlias && slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == canonicalRequestHistory }) {
		successor := migrationGuard{schema: "identity", constraints: []string{scimBulkAliasGuard}, constraintValue: "identity.scim.bulk"}
		var err error
		bulkAlias, err = successor.exists(ctx, state)
		if err != nil {
			return false, err
		}
	}
	for _, history := range catalog {
		guards := mfaClockLeadReadinessGuards(history, readinessCatalogGuardsForHistory(state, history, trustedDeviceSchema), clockLeadSchema)
		guards = socialMFAReadinessGuards(history, guards, socialMFASchema, clockLeadSchema)
		for _, guard := range proxyPreviewClockLeadReadinessGuards(catalog, history, guards) {
			if _, selected := history.owners[guard.version]; !selected {
				continue
			}
			selectedOAuthTerminal := guard.version == oauthSelectedMaximumAgeMigrationVersion && guard.schema == "identity" && slices.Contains(guard.constraints, "commands.identity_command_terminal_shape")
			// The OAuth continuation origin extends whichever origin CHECK an
			// earlier expansion installed, under that same name.
			purposeSuccessor := (history.namespace == enterpriseOIDCLogoutSessionHistory || history.namespace == ssoProviderDeletionSessionOwnerHistory || history.namespace == socialLogoutSessionHistory || history.namespace == socialMFAContinuationHistory) && guard.constraintValue != ""
			// The expired state's cutover reuses the clock-lead check's name, so
			// only its expression shows that the branch is installed.
			expiryBranch := history.namespace == proxyPreviewExpiryHistory && guard.constraintValue != ""
			if history.namespace == adminSessionRevokeHistory || purposeSuccessor || selectedOAuthTerminal || expiryBranch {
				// These purpose checks are mutually exclusive successors on the
				// same journal, not a list of objects that must coexist. The selected
				// OAuth terminal suffix also replaces an existing CHECK in place.
				present, err := guard.exists(ctx, state)
				if err != nil || !present {
					return false, err
				}
				continue
			}
			schemas = append(schemas, guard.schema)
			roles = append(roles, guard.roles...)
			for _, table := range guard.tables {
				tables = append(tables, guard.schema+"."+table)
			}
			for _, column := range guard.columns {
				columns = append(columns, guard.schema+"."+column)
			}
			for _, function := range guard.functions {
				functions = append(functions, guard.schema+"."+function)
			}
			for _, trigger := range guard.triggers {
				triggers = append(triggers, trigger.readinessIdentity(guard.schema))
			}
			for _, constraint := range guard.constraints {
				if bulkAlias && history.namespace == canonicalRequestHistory && constraint == scimSAMLPredecessor {
					constraint = scimBulkAliasGuard
				}
				constraints = append(constraints, guard.schema+"."+constraint)
			}
		}
	}
	// One bounded catalog observation, rather than one round-trip per object.
	// Catalog identities come solely from the immutable selected native sources.
	// Risk's selected cutover reuses the canonical CHECK names, so their presence
	// alone cannot establish that capability counters support device completion.
	trustedDeviceUse := trustedDeviceSchema != ""
	var present bool
	// Guard trigger WHEN conditions are compared as pg_get_triggerdef deparses
	// them, which depends on search_path: pin it so every name is qualified.
	tx, err := state.pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return false, err
	}
	defer func() {
		//glippy:ignore context/no-background -- release the read-only readiness transaction even after caller cancellation.
		rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_ = tx.Rollback(rollback)
	}()
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return false, err
	}
	err = tx.QueryRow(ctx, `SELECT
 NOT EXISTS(SELECT 1 FROM unnest($1::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname=x))
 AND NOT EXISTS(SELECT 1 FROM unnest($2::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname::text||'.'||c.relname::text=x))
 AND NOT EXISTS(SELECT 1 FROM unnest($3::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname=x))
 AND NOT EXISTS(SELECT 1 FROM unnest($4::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE NOT a.attisdropped AND n.nspname::text||'.'||c.relname::text||'.'||a.attname::text=x))
	 AND NOT EXISTS(SELECT 1 FROM unnest($5::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname::text||'.'||p.proname::text=x))
	 AND NOT EXISTS(SELECT 1 FROM unnest($6::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname::text||'.'||c.relname::text||'.'||k.conname::text=x))
	 AND (NOT $7::boolean OR (
	 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$8::text AND c.relname='counter_windows' AND k.conname='counter_windows_dimension_check' AND k.contype='c' AND k.convalidated AND position('identity.mfa.trusted-device-use' IN pg_catalog.pg_get_constraintdef(k.oid))>0 AND position('capability' IN pg_catalog.pg_get_constraintdef(k.oid))>0)
	 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$8::text AND c.relname='counter_snapshots' AND k.conname='counter_snapshots_dimension_check' AND k.contype='c' AND k.convalidated AND position('capability' IN pg_catalog.pg_get_constraintdef(k.oid))>0)
	 ))
	 AND NOT EXISTS(SELECT 1 FROM unnest($9::text[]) x WHERE NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
	 JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
	 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
	 WHERE NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgnargs=0
	 AND n.nspname::text||'.'||c.relname::text||'.'||t.tgname::text||'|'||pn.nspname::text||'.'||p.proname::text||'|'||t.tgtype::text||'|'||
	 COALESCE((SELECT string_agg(a.attname::text,',' ORDER BY a.attname::text COLLATE "C") FROM unnest(t.tgattr::int2[]) k JOIN pg_catalog.pg_attribute a ON a.attrelid=t.tgrelid AND a.attnum=k),'')||
	 CASE WHEN t.tgqual IS NULL THEN '' ELSE '|when='||substring(pg_catalog.pg_get_triggerdef(t.oid) from ' WHEN \((.*)\) EXECUTE FUNCTION ') END=x))`, schemas, tables, roles, columns, functions, constraints, trustedDeviceUse, state.config.Schema, triggers).Scan(&present)
	return present, err
}

// Collision discovery deliberately needs only enough identities to detect an
// unmanaged installation. Runtime presence additionally needs the base objects
// consumed by each selected owner. Keep these names aligned with the native
// sources assembled in migrations.go; do not infer SQL or copy migration DDL.
func readinessCatalogGuards(state *storeState, history migrationHistory) []migrationGuard {
	guards := slices.Clone(history.guards)
	guards = enterpriseOAuth2JITReadinessGuards(state, history, guards)
	guards = enterpriseSAMLJITReadinessGuards(state, history, guards)
	if history.namespace == "identity_sso_provider_scim_org_consumer" {
		// Native ProviderDeletionSCIMOrganizationConsumerMigrationSource phase
		// two renames the validated shadow CHECK to the canonical predecessor
		// name. Discovery retains both identities; readiness needs its successor.
		for i := range guards {
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				if name == "provider_deletion_consumers.provider_deletion_consumers_scim_organization_application_check" {
					guards[i].constraints[j] = "provider_deletion_consumers.provider_deletion_consumers_authorization_application_check"
				}
			}
		}
	}
	if history.namespace == "identity_mfa_trusted_device_use_counters" {
		for i := range guards {
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, constraint := range guards[i].constraints {
				// Risk's native cutover renames the expanded checks back to
				// their canonical identities after validating both replacements.
				switch constraint {
				case "counter_windows.counter_windows_trusted_device_use_v1":
					guards[i].constraints[j] = "counter_windows.counter_windows_dimension_check"
				case "counter_snapshots.counter_snapshots_trusted_device_use_v1":
					guards[i].constraints[j] = "counter_snapshots.counter_snapshots_dimension_check"
				}
			}
		}
	}
	if history.namespace == "identity_mfa" && state.features != nil && state.features.mfaEnrollment != nil && (state.features.mfaEnrollment.revoke != nil || state.features.mfaEnrollment.organizationActions) {
		// Cutover renames the validation constraint. Keep the temporary name
		// for migration discovery, and require only its final successor here.
		guards = slices.DeleteFunc(guards, func(g migrationGuard) bool {
			return g.version == 14 && slices.Contains(g.constraints, "factor_verifications.factor_verifications_device_revoke_purpose_v1") ||
				g.version == 17 && slices.Contains(g.constraints, "factor_verifications.factor_verifications_organization_action_purpose_v1")
		})
	}
	passkeyTOTP := state.features != nil && state.features.passkey != nil && state.features.passkey.totp != nil
	if state.features != nil && state.features.verificationSigninMFA {
		for i := range guards {
			if guards[i].schema != "identity_mfa" {
				continue
			}
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				if name == "continuations.continuations_origin_purpose_check" {
					guards[i].constraints[j] = "continuations.continuations_origin_purpose_v2"
				}
			}
		}
	}
	if state.features != nil && (state.features.migrations.magicSessionSchema != "" || state.features.migrations.passwordTOTP || state.features.migrations.passwordSecurityKey || state.features.migrations.passwordRecovery || state.features.migrations.passwordOTP || state.features.verificationSignin != nil || passkeyTOTP) {
		schema := state.features.migrations.magicSessionSchema
		if schema == "" {
			schema = state.features.migrations.passwordSigninSchema
		}
		// The selected magic-link suffix replaces the earlier purpose and
		// continuation constraints, preserving their older migration checksums.
		// Require the actual successors, never the removed predecessor names;
		// collision discovery must still retain the original history guards.
		for i := range guards {
			if guards[i].schema != schema {
				continue
			}
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, constraint := range guards[i].constraints {
				switch constraint {
				case "session_issuances.session_issuances_purpose_v3", "session_issuances.session_issuances_purpose_v4":
					guards[i].constraints[j] = "session_issuances.session_issuances_purpose_v5"
				case "sessions.session_credential_continuation_v1":
					guards[i].constraints[j] = "sessions.session_credential_continuation_v2"
				}
				if state.features.migrations.magicTOTP || state.features.migrations.passwordTOTP || state.features.migrations.passwordSecurityKey || state.features.migrations.passwordRecovery || state.features.migrations.passwordOTP || state.features.verificationTOTP != nil || passkeyTOTP {
					switch guards[i].constraints[j] {
					case "session_issuances.session_issuances_purpose_v5":
						guards[i].constraints[j] = "session_issuances.session_issuances_purpose_v6"
					case "sessions.session_credential_continuation_v2":
						guards[i].constraints[j] = "sessions.session_credential_continuation_v3"
					case "sessions.session_record_binding_v5":
						guards[i].constraints[j] = "sessions.session_record_binding_v6"
					}
				}
				if state.features.migrations.passwordTOTP || state.features.migrations.passwordSecurityKey || state.features.migrations.passwordRecovery || state.features.migrations.passwordOTP || passkeyTOTP {
					switch guards[i].constraints[j] {
					case "sessions.session_record_binding_v6":
						guards[i].constraints[j] = "sessions.session_record_binding_v7"
					case "sessions.session_credential_continuation_v3":
						guards[i].constraints[j] = "sessions.session_credential_continuation_v4"
					}
				}
				if state.features.migrations.passwordRecovery || state.features.migrations.passwordOTP {
					switch guards[i].constraints[j] {
					case "sessions.session_record_binding_v7":
						guards[i].constraints[j] = "sessions.session_record_binding_v8"
					case "sessions.session_credential_continuation_v4":
						guards[i].constraints[j] = "sessions.session_credential_continuation_v5"
					}
				}
				if state.features.migrations.passwordOTP {
					// MFAOTPRecordMigrationSource replaces these recovery-profile
					// constraints; require its installed successors, not removed names.
					switch guards[i].constraints[j] {
					case "sessions.session_record_binding_v8":
						guards[i].constraints[j] = "sessions.session_record_binding_v9"
					case "sessions.session_credential_continuation_v5":
						guards[i].constraints[j] = "sessions.session_credential_continuation_v6"
					}
				}
				if state.features.verificationSignin != nil {
					switch guards[i].constraints[j] {
					case "session_issuances.session_issuances_purpose_v5", "session_issuances.session_issuances_purpose_v6":
						guards[i].constraints[j] = "session_issuances.session_issuances_purpose_v7"
					}
				}
				if state.features.verificationSessionLineage == VerificationBeforeMFA && (state.features.verificationTOTP != nil || state.features.migrations.magicTOTP || state.features.migrations.passwordTOTP || state.features.migrations.passwordSecurityKey || state.features.migrations.passwordRecovery || state.features.migrations.passwordOTP) {
					switch guards[i].constraints[j] {
					case "session_issuances.session_issuances_purpose_v5", "session_issuances.session_issuances_purpose_v6", "session_issuances.session_issuances_purpose_v7":
						guards[i].constraints[j] = "session_issuances.session_issuances_purpose_v8"
					}
				}
			}
		}
	}
	switch history.namespace {
	case "":
		guards = append(guards,
			migrationGuard{version: 1, schema: "identity", tables: []string{"users", "identity_users_status_order"}},
			migrationGuard{version: 1000, schema: state.config.Schema, tables: []string{"issued_evidence", "risk_issued_expiry_order", "risk_issued_subject_order"}})
		if state.features == nil {
			break
		}
		c := state.features.migrations
		guards = append(guards,
			migrationGuard{version: 1100, schema: c.otpSchema, tables: []string{"digest_keys", "challenges", "otp_issued_expiry", "otp_terminal_retention", "otp_consuming_owner"}, functions: []string{"guard_challenge"}},
			migrationGuard{version: 1250, schema: "identity", tables: []string{"identity_delivery_due"}, functions: []string{"delivery_intent_immutable"}})
		for _, profile := range []struct {
			version uint64
			schema  string
		}{{1200, c.sessionSchema}, {1210, c.authenticatedSchema}, {1410, c.signinSchema}} {
			guards = append(guards, migrationGuard{version: migrations.Version(profile.version), schema: profile.schema, tables: []string{"families", "sessions", "session_owner_order", "session_family_order", "session_expiry_order"}, columns: []string{"sessions.digest"}})
		}
	case "audit":
		// Version 2 replaces the original retention time index with the order
		// index already represented by its suffix guard. Require only identities
		// retained by the fully selected history, never a superseded object.
		guards = append(guards, migrationGuard{version: 1, schema: "audit", tables: []string{"records", "retention_events", "records_tenant_time_idx", "records_actor_time_idx", "records_subject_time_idx", "records_action_time_idx", "records_correlation_time_idx", "records_time_idx"}, functions: []string{"lock_retention_event", "prune_record", "reject_record_update", "append_record"}})
	case "identity_password":
		guards = append(guards,
			migrationGuard{version: 1, schema: "identity_password", tables: []string{"credentials"}},
			migrationGuard{version: 2, schema: "identity_password", tables: []string{"replacements"}},
			migrationGuard{version: 3, schema: "identity_password", tables: []string{"reauthentication_records"}},
			migrationGuard{version: 5, schema: "identity_password", tables: []string{"signin_records"}})
	}
	if state.features != nil && state.features.username != nil {
		u := state.features.username
		for i := range guards {
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				// Native forward migrations replace only these named predecessor
				// constraints. Require the actual installed successor; do not
				// alter historical collision guards or accept a missing constraint.
				if u.signup != nil && guards[i].schema == "identity" {
					switch name {
					case "registration_bindings.identity_registration_purpose_v2":
						guards[i].constraints[j] = "registration_bindings.identity_registration_purpose_v3"
					case "registration_bindings.identity_registration_disposition_v2":
						guards[i].constraints[j] = "registration_bindings.identity_registration_disposition_v3"
					}
				}
				if u.signup != nil && guards[i].schema == "identity_mfa" && name == "factor_authorities.factor_authorities_initialized_purpose_v2" {
					guards[i].constraints[j] = "factor_authorities.factor_authorities_initialized_purpose_v3"
				}
				if u.totp != nil && guards[i].schema == "identity_mfa" && (name == "continuations.continuations_origin_purpose_check" || name == "continuations.continuations_origin_purpose_v2") {
					guards[i].constraints[j] = "continuations.continuations_origin_purpose_username_v1"
				}
				if u.totp != nil && guards[i].schema == "identity_password" && name == "mfa_primary_records.mfa_primary_records_purpose_check" {
					guards[i].constraints[j] = "mfa_primary_records.mfa_primary_records_purpose_v2"
				}
				if u.signin != nil && guards[i].schema == state.features.migrations.passwordSigninSchema {
					switch name {
					case "session_issuances.session_issuances_purpose_v3", "session_issuances.session_issuances_purpose_v4", "session_issuances.session_issuances_purpose_v5", "session_issuances.session_issuances_purpose_v6", "session_issuances.session_issuances_purpose_v7", "session_issuances.session_issuances_purpose_v8":
						guards[i].constraints[j] = "session_issuances.session_issuances_purpose_username_v1"
					}
				}
			}
		}
	}
	if state.features != nil && state.features.phoneSignin != nil {
		phoneTOTP := state.features.phoneSignin.totp != nil
		for i := range guards {
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				// The phone suffix replaces both provenance constraints. Keep
				// predecessor histories immutable but require their real installed
				// successors, including the username password-record guard.
				if guards[i].schema == "identity_password" && name == "signin_records.signin_records_purpose_v2" {
					guards[i].constraints[j] = "signin_records.signin_records_purpose_phone_v1"
				}
				if phoneTOTP && guards[i].schema == "identity_password" && (name == "mfa_primary_records.mfa_primary_records_purpose_check" || name == "mfa_primary_records.mfa_primary_records_purpose_v2") {
					guards[i].constraints[j] = "mfa_primary_records.mfa_primary_records_purpose_phone_v1"
				}
				if phoneTOTP && guards[i].schema == "identity_mfa" && (name == "continuations.continuations_origin_purpose_check" || name == "continuations.continuations_origin_purpose_v2" || name == "continuations.continuations_origin_purpose_username_v1") {
					guards[i].constraints[j] = "continuations.continuations_origin_purpose_phone_v1"
				}
				if guards[i].schema != state.features.migrations.passwordSigninSchema {
					continue
				}
				switch name {
				case "session_issuances.session_issuances_purpose_v3", "session_issuances.session_issuances_purpose_v4", "session_issuances.session_issuances_purpose_v5", "session_issuances.session_issuances_purpose_v6", "session_issuances.session_issuances_purpose_v7", "session_issuances.session_issuances_purpose_v8", "session_issuances.session_issuances_purpose_username_v1":
					guards[i].constraints[j] = "session_issuances.session_issuances_purpose_phone_password_v1"
				}
			}
		}
	}
	if state.features != nil && state.features.phoneOTPSignin != nil {
		for i := range guards {
			if guards[i].schema != state.features.migrations.signinSchema {
				continue
			}
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				switch name {
				case "session_issuances.session_issuances_purpose_v2", "session_issuances.session_issuances_purpose_v3", "session_issuances.session_issuances_purpose_v4", "session_issuances.session_issuances_purpose_v5", "session_issuances.session_issuances_purpose_v6", "session_issuances.session_issuances_purpose_v7", "session_issuances.session_issuances_purpose_v8", "session_issuances.session_issuances_purpose_username_v1", "session_issuances.session_issuances_purpose_phone_password_v1":
					guards[i].constraints[j] = "session_issuances.session_issuances_purpose_phone_otp_v1"
				}
			}
		}
	}
	if state.features != nil && state.features.anonymous != nil {
		a := state.features.anonymous
		for i := range guards {
			if guards[i].schema != a.sessions.Schema {
				continue
			}
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				// Native anonymous issuance is installed last and preserves the
				// complete selected purpose set. Readiness follows that actual
				// successor, not a constraint deliberately replaced by its owner.
				switch name {
				case "session_issuances.session_issuances_purpose_check", "session_issuances.session_issuances_purpose_v2", "session_issuances.session_issuances_purpose_v3", "session_issuances.session_issuances_purpose_v4", "session_issuances.session_issuances_purpose_v5", "session_issuances.session_issuances_purpose_v6", "session_issuances.session_issuances_purpose_v7", "session_issuances.session_issuances_purpose_v8", "session_issuances.session_issuances_purpose_username_v1", "session_issuances.session_issuances_purpose_phone_password_v1", "session_issuances.session_issuances_purpose_phone_otp_v1", "session_issuances.session_issuances_purpose_anonymous_v1":
					guards[i].constraints[j] = "session_issuances.session_issuances_purpose_anonymous_v1"
					if a.upgrade != nil {
						guards[i].constraints[j] = "session_issuances.session_issuances_purpose_anonymous_upgrade_v1"
					}
				case "anonymous_disposals.anonymous_disposals_purpose_check", "anonymous_disposals.anonymous_disposals_purpose_upgrade_v1":
					// The selected expiry suffix retains older purposes but replaces
					// their constraint identity. Keep installed migration bytes and
					// collision guards intact; runtime readiness follows the suffix.
					if a.cleanup != nil {
						guards[i].constraints[j] = "anonymous_disposals.anonymous_disposals_purpose_expiry_v1"
					}
				}
			}
		}
	}
	if state.features != nil && state.features.passkey != nil {
		p := state.features.passkey
		for i := range guards {
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, name := range guards[i].constraints {
				if passkeyTOTP {
					// The selected native suffixes replace these exact CHECKs;
					// historical collision guards stay unchanged while readiness
					// requires their actually installed successors.
					switch {
					case guards[i].schema == "identity_mfa" && (name == "continuations.continuations_origin_purpose_check" || name == "continuations.continuations_origin_purpose_v2" || name == "continuations.continuations_origin_purpose_username_v1" || name == "continuations.continuations_origin_purpose_phone_v1"):
						guards[i].constraints[j] = "continuations.continuations_origin_purpose_passkey_v1"
					case guards[i].schema == p.schema && (name == "sessions.session_record_binding_v6" || name == "sessions.session_record_binding_v7" || name == "sessions.session_record_binding_v8" || name == "sessions.session_record_binding_v9"):
						guards[i].constraints[j] = "sessions.session_record_binding_passkey_mfa_v1"
					case guards[i].schema == p.schema && (name == "sessions.session_credential_continuation_v3" || name == "sessions.session_credential_continuation_v4" || name == "sessions.session_credential_continuation_v5" || name == "sessions.session_credential_continuation_v6"):
						guards[i].constraints[j] = "sessions.session_credential_continuation_passkey_mfa_v1"
					}
				}
				// The native passkey suffix replaces this exact selected CHECK
				// while preserving its predicate. Require the actual successor,
				// not a removed name or a looser absence exception.
				if guards[i].schema == p.schema && name == "session_issuances."+p.predecessor {
					guards[i].constraints[j] = "session_issuances.session_issuances_purpose_passkey_v1"
				}
				if p.signup != nil {
					// Signup's forward owners replace these selected predecessor
					// names, never their historical migration/collision identities.
					switch {
					case guards[i].schema == p.schema && guards[i].constraints[j] == "session_issuances.session_issuances_purpose_passkey_v1":
						guards[i].constraints[j] = "session_issuances.session_issuances_purpose_passkey_signup_v1"
					case guards[i].schema == "identity" && (name == "registration_bindings.identity_registration_purpose_v2" || name == "registration_bindings.identity_registration_purpose_v3"):
						guards[i].constraints[j] = "registration_bindings.identity_registration_purpose_v4"
					case guards[i].schema == "identity" && (name == "registration_bindings.identity_registration_disposition_v2" || name == "registration_bindings.identity_registration_disposition_v3"):
						guards[i].constraints[j] = "registration_bindings.identity_registration_disposition_v4"
					case guards[i].schema == "identity_mfa" && (name == "factor_authorities.factor_authorities_initialized_purpose_v2" || name == "factor_authorities.factor_authorities_initialized_purpose_v3"):
						guards[i].constraints[j] = "factor_authorities.factor_authorities_initialized_purpose_v4"
					}
				}
			}
		}
	}
	guards = oneTapSignupReadinessGuards(state, guards)
	issuanceSchema, issuanceConstraint, oneTapSchema, transferSchema := "", "", "", ""
	if f := state.features; f != nil {
		if f.session != nil && f.session.transferHistory != nil {
			transferSchema = f.session.transferHistory.schema
		}
		if f.oneTap != nil && f.oneTap.complete != nil {
			oneTapSchema = f.oneTap.session.Schema
		}
		if f.enterpriseSAML != nil && f.enterpriseSAML.idpStorage {
			issuanceSchema, issuanceConstraint = f.enterpriseSAML.sessionSchema, samlIDPSessionIssuanceConstraint
		} else if f.enterpriseSAML != nil {
			issuanceSchema, issuanceConstraint = f.enterpriseSAML.sessionSchema, "session_issuances.session_issuances_purpose_sso_saml_v1"
		} else if f.enterpriseOAuth2 != nil {
			issuanceSchema, issuanceConstraint = f.enterpriseOAuth2.sessionSchema, "session_issuances.session_issuances_purpose_sso_oauth2_v1"
		} else if f.enterpriseOIDC != nil {
			issuanceSchema, issuanceConstraint = f.enterpriseOIDC.sessionSchema, "session_issuances.session_issuances_purpose_sso_oidc_v1"
		} else if f.socialOAuth != nil && f.socialOAuth.signin != nil {
			issuanceSchema, issuanceConstraint = f.socialOAuth.signin.sessionSchema, "session_issuances.session_issuances_purpose_oauth_v1"
		}
		// OAuth MFA's issuance expansion follows every other issuance
		// expansion of its schema, so its CHECK is that schema's final one.
		if f.socialOAuth != nil && f.socialOAuth.signin != nil && f.socialOAuth.signin.totp != nil && (issuanceSchema == "" || issuanceSchema == f.socialOAuth.signin.sessionSchema) {
			issuanceSchema, issuanceConstraint = f.socialOAuth.signin.sessionSchema, socialMFAIssuanceGuard
		}
	}
	if issuanceConstraint != "" || oneTapSchema != "" || transferSchema != "" {
		for i := range guards {
			constraintName := issuanceConstraint
			if transferSchema != "" && guards[i].schema == transferSchema {
				constraintName = transferSessionIssuanceConstraint
			} else if oneTapSchema != "" && guards[i].schema == oneTapSchema {
				constraintName = oneTapSessionIssuanceConstraint
			} else if issuanceConstraint == "" || guards[i].schema != issuanceSchema {
				continue
			}
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, constraint := range guards[i].constraints {
				// The final native purpose expansion preserves the installed
				// predicate under a new name. Collision/history guards stay unchanged.
				if strings.HasPrefix(constraint, "session_issuances.session_issuances_purpose_") {
					guards[i].constraints[j] = constraintName
				}
			}
		}
	}
	if f := state.features; f != nil && f.enterpriseSAML != nil && f.enterpriseSAML.logoutStart != nil &&
		history.namespace == enterpriseOIDCLogoutSessionHistory {
		for i := range guards {
			if guards[i].schema != f.enterpriseSAML.sessionSchema {
				continue
			}
			guards[i].constraints = slices.Clone(guards[i].constraints)
			for j, constraint := range guards[i].constraints {
				if constraint == "session_revocations."+enterpriseOIDCLogoutSessionConstraint {
					// The SAML expansion preserves the previous predicate
					// but deliberately replaces the predecessor's name.
					guards[i].constraints[j] = "session_revocations." + enterpriseSAMLLogoutStartConstraint
				}
			}
		}
	}
	if f := state.features; f != nil && f.passwordTrustedDeviceUse != nil {
		schema := f.passwordTrustedDeviceUse.state().base.config.Session.Schema
		return trustedDeviceUseReadinessGuards(guards, schema)
	}
	if f := state.features; f != nil && f.phoneSignin != nil && f.phoneSignin.trustedDeviceUse != nil {
		schema := f.phoneSignin.trustedDeviceUse.state().base.config.Session.Schema
		return trustedDeviceUseReadinessGuards(guards, schema)
	}
	return guards
}

func readinessCatalogGuardsForHistory(state *storeState, history migrationHistory, trustedDeviceSchema string) []migrationGuard {
	guards := trustedDeviceUseReadinessGuards(readinessCatalogGuards(state, history), trustedDeviceSchema)
	guards = securityKeySessionReadinessGuards(state, guards)
	guards = phoneSignupReadinessGuards(state, guards)
	guards = phoneOTPTOTPReadinessGuards(state, guards)
	guards = organizationMFAPasswordReadinessGuards(state, guards)
	return anonymousDisplayReadinessGuards(state, history, guards)
}

// The phone SMS-code MFA suffix is installed last and replaces whichever
// continuation-origin and session-record CHECKs preceded it. Historical
// collision guards stay unchanged; readiness requires the installed successors.
func phoneOTPTOTPReadinessGuards(state *storeState, guards []migrationGuard) []migrationGuard {
	f := state.features
	if f == nil || f.phoneOTPSignin == nil || f.phoneOTPSignin.totp == nil {
		return guards
	}
	schema := f.phoneOTPSessionSchema()
	guards = slices.Clone(guards)
	for i := range guards {
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			switch {
			case guards[i].schema == "identity_mfa" && strings.HasPrefix(name, "continuations.continuations_origin_purpose_"):
				guards[i].constraints[j] = "continuations.continuations_origin_purpose_phone_otp_v1"
			case guards[i].schema == schema && strings.HasPrefix(name, "sessions.session_record_binding_"):
				guards[i].constraints[j] = "sessions.session_record_binding_phone_otp_mfa_v1"
			case guards[i].schema == schema && strings.HasPrefix(name, "sessions.session_credential_continuation_"):
				guards[i].constraints[j] = "sessions.session_credential_continuation_phone_otp_mfa_v1"
			}
		}
	}
	return guards
}

func trustedDeviceUseCatalogSchema(catalog []migrationHistory) string {
	for _, history := range catalog {
		if history.namespace == "identity_session_trusted_device_record" && len(history.guards) != 0 {
			return history.guards[0].schema
		}
	}
	return ""
}

func trustedDeviceUseReadinessGuards(guards []migrationGuard, schema string) []migrationGuard {
	if schema == "" {
		return guards
	}
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, constraint := range guards[i].constraints {
			// Native cutovers retain the selected predicates but drop these
			// predecessors. Retained schema follows the same final identities
			// even when runtime device use is off; collision guards stay intact.
			switch constraint {
			case "sessions.session_record_binding_v6", "sessions.session_record_binding_v7", "sessions.session_record_binding_v8", "sessions.session_record_binding_v9", "sessions.session_record_binding_passkey_mfa_v1":
				guards[i].constraints[j] = "sessions.session_record_binding_trusted_device_v1"
			case "sessions.session_credential_continuation_v3", "sessions.session_credential_continuation_v4", "sessions.session_credential_continuation_v5", "sessions.session_credential_continuation_v6", "sessions.session_credential_continuation_passkey_mfa_v1":
				guards[i].constraints[j] = "sessions.session_credential_continuation_trusted_device_v1"
			default:
				if strings.HasPrefix(constraint, "session_issuances.session_issuances_purpose_") {
					guards[i].constraints[j] = "session_issuances.session_issuances_purpose_device_use_v1"
				}
			}
		}
	}
	return guards
}

// securityKeySessionReadinessGuards requires the security-key session record
// successors in place of the predecessors its cutover drops. The names are
// exactly SecurityKeyMFARecordMigrationSource's accepted predecessors. It
// follows trusted-device use; the suffixes installed after security-key MFA
// (phone SMS-code, organization password MFA and OAuth MFA, which accept it
// as their predecessor) rewrite its names in their own later passes, and
// their names are never rewritten here. Historical collision guards stay
// intact.
func securityKeySessionReadinessGuards(state *storeState, guards []migrationGuard) []migrationGuard {
	f := state.features
	if f == nil || !f.migrations.passwordSecurityKey || f.migrations.passwordSigninSchema == "" {
		return guards
	}
	schema := f.migrations.passwordSigninSchema
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, constraint := range guards[i].constraints {
			switch constraint {
			case "sessions.session_record_binding_v6", "sessions.session_record_binding_v7", "sessions.session_record_binding_v8", "sessions.session_record_binding_v9", "sessions.session_record_binding_passkey_mfa_v1", "sessions.session_record_binding_trusted_device_v1", "sessions.session_record_binding_password_mfa_v1":
				guards[i].constraints[j] = "sessions.session_record_binding_security_key_mfa_v1"
			case "sessions.session_credential_continuation_v3", "sessions.session_credential_continuation_v4", "sessions.session_credential_continuation_v5", "sessions.session_credential_continuation_v6", "sessions.session_credential_continuation_passkey_mfa_v1", "sessions.session_credential_continuation_trusted_device_v1", "sessions.session_credential_continuation_password_mfa_v1":
				guards[i].constraints[j] = "sessions.session_credential_continuation_security_key_mfa_v1"
			}
		}
	}
	return guards
}

// oauthMFASchemaReadiness maps an OAuth MFA schema check's result to its
// readiness code: a schema the checks refuse (ForbiddenError) is
// schema_incompatible, one they could not read is schema_unavailable, and a
// passing check has no code.
func oauthMFASchemaReadiness(err error) ReadinessCode {
	switch {
	case err == nil:
		return ""
	case errors.As(err, new(identity.ForbiddenError)):
		return "schema_incompatible"
	default:
		return "schema_unavailable"
	}
}
