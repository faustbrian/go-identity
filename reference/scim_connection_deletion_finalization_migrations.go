package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

// Native SCIM deletion histories use independent permanent ledgers so selecting
// terminal custody never renumbers or rewrites an installed Reference prefix.
const (
	SCIMConnectionDeletionPreparationMigrationNamespace = "identity_scim_connection_deletion_preparation"
	SCIMStandalonePreparationMigrationNamespace         = "identity_scim_standalone_preparation"
	SCIMStandalonePreparationGuardMigrationNamespace    = "identity_scim_standalone_preparation_guard"
	SCIMStandalonePreparationCutoverMigrationNamespace  = "identity_scim_standalone_preparation_cutover"
	SCIMConnectionDeletionSCIMAcknowledgementNamespace  = "identity_scim_connection_deletion_scim_ack"
	SCIMConnectionDeletionSettlementMigrationNamespace  = "identity_scim_connection_deletion_settlement"
	scimSharedPreparationDispositionHistory             = "identity_request_preparation_disposition"
)

// SCIMDeletionHistoryPhase selects a forward-only rollout on one PostgreSQL
// primary. Changing the phase never runs migrations or opens a route.
type SCIMDeletionHistoryPhase uint8

const (
	// SCIMDeletionHistoryPrepare selects prerequisite histories and provenance
	// on standalone PATCH writers without enforcing cutover.
	SCIMDeletionHistoryPrepare SCIMDeletionHistoryPhase = iota + 1
	// SCIMDeletionHistoryCutover additionally selects the native write guard.
	// Apply it only after every Reference and external writer has been upgraded.
	SCIMDeletionHistoryCutover
	// SCIMDeletionHistoryTerminal additionally selects the native settlement
	// histories. Retain this phase to disable the operator without downgrading.
	SCIMDeletionHistoryTerminal
)

func validateSCIMDeletionSelection(c StoreConfiguration) error {
	phase := c.SCIMDeletionHistory
	invalid := identity.InvalidInputError{Field: scimConnectionDeletionFinalizationField}
	if phase > SCIMDeletionHistoryTerminal {
		return invalid
	}
	if phase != 0 && (c.Organization == nil || c.Session == nil || c.OTP == nil || c.ProviderDiscovery != nil ||
		c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil) {
		return invalid
	}
	if n := c.SCIMConnectionDeletionFinalization; n != nil && (phase != SCIMDeletionHistoryTerminal ||
		nilServerDependency(n.Native.Authorization) || nilServerDependency(n.Privacy) || nilServerDependency(n.MaterialDisposition)) {
		return invalid
	}
	return nil
}

func (s StoreSet) scimDeletionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.scimDeletionHistory == 0 {
		return catalog, nil
	}
	catalog, err := appendSCIMConnectionDeletionPreparationHistories(ctx, catalog)
	if err != nil || f.scimDeletionHistory == SCIMDeletionHistoryPrepare {
		return catalog, err
	}
	catalog, err = appendSCIMStandalonePreparationCutoverHistory(ctx, catalog)
	if err != nil || f.scimDeletionHistory == SCIMDeletionHistoryCutover {
		return catalog, err
	}
	return appendSCIMConnectionDeletionTerminalHistories(ctx, catalog)
}

// SCIMDeletionMigration is one immutable, native-executed history. The
// namespace selects the ledger; the source preserves the native transaction
// mode, including indexes that must run outside a transaction.
type SCIMDeletionMigration struct {
	Namespace string
	Source    migrations.Source
}

// SCIMDeletionMigrations returns the selected native histories in dependency
// order, after the transactional Reference plan has been applied. Use the
// existing migrations runner and each exact namespace. This performs no IO.
// Finish the Prepare rollout on every writer before applying Cutover; finish
// Cutover before applying Terminal. External writers are operator-owned.
func (s StoreSet) SCIMDeletionMigrations(ctx context.Context) ([]SCIMDeletionMigration, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: scimConnectionDeletionFinalizationField}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || s.state.features == nil || s.state.features.scimDeletionHistory == 0 {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	var selected []SCIMDeletionMigration
	for _, h := range catalog {
		if nativeSCIMDeletionHistory(h.namespace) {
			selected = append(selected, SCIMDeletionMigration{Namespace: h.namespace, Source: fixedMigrationSource(slices.Clone(h.history))})
		}
	}
	return selected, nil
}

func nativeSCIMDeletionHistory(namespace string) bool {
	switch namespace {
	case SCIMConnectionDeletionPreparationMigrationNamespace, SCIMStandalonePreparationMigrationNamespace,
		SCIMStandalonePreparationGuardMigrationNamespace, SCIMStandalonePreparationCutoverMigrationNamespace,
		SCIMConnectionDeletionSCIMAcknowledgementNamespace, SCIMConnectionDeletionSettlementMigrationNamespace:
		return true
	default:
		return false
	}
}

func (s StoreSet) requireSCIMDeletionMigrations(ctx context.Context) error {
	f := s.state.features
	if f.scimDeletionHistory == 0 {
		return s.requireSCIMDeletionStorage(ctx)
	}
	snapshots, err := s.discoverMigrations(ctx, []ModuleID{"scim/postgres", "identity/postgres"})
	if err != nil {
		return err
	}
	var histories []migrationHistory
	for _, snapshot := range snapshots {
		h := snapshot.history
		if !nativeSCIMDeletionHistory(h.namespace) && h.namespace != scimProjectionHistory && h.namespace != scimManagedHistory &&
			h.namespace != scimBulkHistory && h.namespace != scimConnectionDeletionHistory && h.namespace != scimSharedPreparationDispositionHistory {
			continue
		}
		for _, status := range snapshot.statuses {
			if status.Compatibility != MigrationCompatible {
				return identity.UnavailableError{}
			}
		}
		histories = append(histories, h)
	}
	present, err := readinessSchemaPresent(ctx, s.state, histories)
	if err != nil || !present {
		return checkFailure(ctx, err)
	}
	return s.requireSCIMDeletionStorage(ctx)
}

func (s StoreSet) requireSCIMDeletionStorage(ctx context.Context) error {
	f := s.state.features
	phase := f.scimDeletionHistory
	if phase == 0 {
		if f.httpManagedSCIMUsers == nil || !f.httpManagedSCIMUsers.patchUser {
			return nil
		}
		// A legacy PATCH graph cannot stay ready after this primary cuts over.
		guard := migrationGuard{schema: "scim", functions: []string{"require_proven_standalone_preparation"}}
		present, err := guard.exists(ctx, s.state)
		if err != nil || present {
			return checkFailure(ctx, err)
		}
		return nil
	}

	var ready bool
	err := s.state.pool.Raw().QueryRow(ctx, scimDeletionStorageQuery, phase >= SCIMDeletionHistoryCutover, phase == SCIMDeletionHistoryTerminal).Scan(&ready)
	if err != nil || !ready {
		return checkFailure(ctx, err)
	}
	return nil
}

// The native migrations validate the complete definitions on install. During
// readiness, the ledger alone cannot prove the live guard, constraint and
// indexes still exist and are usable. Only PostgreSQL catalogs are queried.
const scimDeletionStorageQuery = `SELECT
 NOT EXISTS (SELECT 1 FROM (VALUES
  ('scim_managed_standalone_preparation_connection_guard', 'scim.require_current_standalone_preparation_connection()', false),
  ('scim_managed_standalone_preparation_cutover_guard', 'scim.require_proven_standalone_preparation()', true)
 ) g(name, fn, cutover) WHERE (NOT g.cutover OR $1) AND NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass('identity.request_key_mappings') AND t.tgname=g.name
    AND t.tgfoid=pg_catalog.to_regprocedure(g.fn) AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')))
 AND (NOT $2 OR (
  EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
   WHERE c.conrelid=pg_catalog.to_regclass('scim.connection_delete_cascades')
     AND c.conname='connection_delete_cascades_terminal_check' AND c.contype='c' AND c.convalidated)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
   WHERE c.conrelid=pg_catalog.to_regclass('scim.connection_delete_cascades') AND c.conname='connection_delete_cascades_state_check')
  AND NOT EXISTS (SELECT 1 FROM (VALUES ('connection_delete_cascades_terminal_command_unique'),
   ('connection_delete_cascades_terminal_event_unique')) expected(name) WHERE NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid=pg_catalog.to_regclass('scim.'||expected.name)
      AND i.indrelid=pg_catalog.to_regclass('scim.connection_delete_cascades')
      AND i.indisvalid AND i.indisready AND i.indislive AND i.indisunique))))`

// appendSCIMConnectionDeletionPreparationHistories selects storage, not a
// cleanup policy, producer, writer rollout or cutover. The existing managed,
// projection, Bulk and deletion histories must already be selected. In
// particular, identity_scim_connection_deletion versions 1..4 stay untouched.
//
// SSO directory-source retirement, organization membership removal and the
// audit consumer remain separately selected native owners. Their actual
// checkpoints must be delivered through the native receiver operations;
// selecting these empty receiver tables cannot replace producer work.
func appendSCIMConnectionDeletionPreparationHistories(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if err := requireSCIMDeletionHistories(ctx, catalog, scimProjectionHistory, scimManagedHistory, scimBulkHistory, scimConnectionDeletionHistory); err != nil {
		return nil, err
	}
	catalog, disposition, err := ensureSCIMSharedPreparationDispositionHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	preparation, err := scimConnectionDeletionPreparationMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	standalone, err := scimStandalonePreparationMigrationHistory(ctx, disposition)
	if err != nil {
		return nil, err
	}
	guard, err := scimDeletionNativeMigrationHistory(ctx, SCIMStandalonePreparationGuardMigrationNamespace, "scim/postgres",
		[]migrations.Source{scimpg.ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 1}},
		[]migrationGuard{{version: 1, schema: "scim", functions: []string{"require_current_standalone_preparation_connection"}}})
	if err != nil {
		return nil, err
	}
	for _, history := range []migrationHistory{preparation, standalone, guard} {
		catalog, err = appendExactSCIMDeletionHistory(catalog, history)
		if err != nil {
			return nil, err
		}
	}
	return catalog, nil
}

// appendSCIMStandalonePreparationCutoverHistory is a distinct operator-selected
// rollout boundary. Native requires every provisioning writer to select
// WithStandalonePatchPreparationProvenance after preparation installation and
// before this cutover is applied. Catalog selection cannot attest that rollout.
// Do not append this during the first preparation-only deployment.
func appendSCIMStandalonePreparationCutoverHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if err := requireSCIMDeletionHistories(ctx, catalog, SCIMStandalonePreparationMigrationNamespace, SCIMStandalonePreparationGuardMigrationNamespace); err != nil {
		return nil, err
	}
	history, err := scimDeletionNativeMigrationHistory(ctx, SCIMStandalonePreparationCutoverMigrationNamespace, "scim/postgres",
		[]migrations.Source{scimpg.ManagedConnectionStandalonePreparationCutoverCompatibleMigrationSource{Version: 1}},
		[]migrationGuard{{version: 1, schema: "scim", functions: []string{"require_proven_standalone_preparation"}}})
	if err != nil {
		return nil, err
	}
	return appendExactSCIMDeletionHistory(catalog, history)
}

// appendSCIMConnectionDeletionTerminalHistories selects the fourth local
// checkpoint and the exact four native settlement phases after the separately
// selected writer cutover. The native runner must retain each namespace, phase
// identity and transaction mode. In particular its two concurrent indexes must
// run outside a transaction; ReferenceMigrationApply must not execute a suffix
// by skipping those indexes. A failed index requires native explicit recovery,
// never synthesized successful ledger records or IF NOT EXISTS adoption.
func appendSCIMConnectionDeletionTerminalHistories(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if err := requireSCIMDeletionHistories(ctx, catalog, SCIMConnectionDeletionPreparationMigrationNamespace,
		SCIMStandalonePreparationMigrationNamespace, SCIMStandalonePreparationGuardMigrationNamespace, SCIMStandalonePreparationCutoverMigrationNamespace); err != nil {
		return nil, err
	}
	ack, err := scimDeletionNativeMigrationHistory(ctx, SCIMConnectionDeletionSCIMAcknowledgementNamespace, "scim/postgres",
		[]migrations.Source{scimpg.ConnectionDeletionSCIMAcknowledgementMigrationSource{Version: 1}},
		[]migrationGuard{{version: 1, schema: "scim", tables: []string{"connection_delete_scim_acknowledgements"}}})
	if err != nil {
		return nil, err
	}
	settlement, err := scimDeletionNativeMigrationHistory(ctx, SCIMConnectionDeletionSettlementMigrationNamespace, "scim/postgres",
		[]migrations.Source{scimpg.ConnectionDeletionSettlementMigrationSource{Version: 1, CommandIndexVersion: 2, EventIndexVersion: 3, ValidationVersion: 4}},
		[]migrationGuard{
			{version: 1, schema: "scim", columns: []string{"connection_delete_cascades.terminal_command_id", "connection_delete_cascades.terminal_event_id", "connection_delete_cascades.terminal_version", "connection_delete_cascades.terminal_at", "connection_delete_cascades.settled_hold_revision"}},
			{version: 2, schema: "scim", tables: []string{"connection_delete_cascades_terminal_command_unique"}},
			{version: 3, schema: "scim", tables: []string{"connection_delete_cascades_terminal_event_unique"}},
		})
	if err != nil {
		return nil, err
	}
	catalog, err = appendExactSCIMDeletionHistory(catalog, ack)
	if err != nil {
		return nil, err
	}
	return appendExactSCIMDeletionHistory(catalog, settlement)
}

func scimConnectionDeletionPreparationMigrationHistory(ctx context.Context) (migrationHistory, error) {
	return scimDeletionNativeMigrationHistory(ctx, SCIMConnectionDeletionPreparationMigrationNamespace, "scim/postgres",
		[]migrations.Source{
			scimpg.ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 1},
			scimpg.ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 2},
			scimpg.ConnectionDeletionBulkInventoryMigrationSource{Version: 3},
			scimpg.ConnectionDeletionBulkProgressMigrationSource{Version: 4},
			scimpg.ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 5},
			scimpg.ConnectionDeletionHoldDecisionMigrationSource{Version: 6},
			scimpg.ConnectionDeletionVerifierDispositionMigrationSource{Version: 7, ValidationVersion: 8},
			scimpg.ConnectionDeletionMappingDispositionMigrationSource{Version: 9},
			scimpg.ConnectionDeletionExternalIDDispositionMigrationSource{Version: 10},
			scimpg.ConnectionDeletionBulkChildSettlementMigrationSource{Version: 11},
			scimpg.ConnectionDeletionBulkChildSettlementValidationMigrationSource{Version: 12},
			scimpg.ConnectionDeletionBulkPreparationDispositionMigrationSource{Version: 13},
		},
		[]migrationGuard{
			{version: 1, schema: "scim", tables: []string{"connection_delete_audit_acknowledgements"}},
			{version: 2, schema: "scim", tables: []string{"connection_delete_sso_acknowledgements"}},
			{version: 3, schema: "scim", tables: []string{"bulk_requests_connection_deletion_idx"}},
			{version: 4, schema: "scim", tables: []string{"connection_delete_bulk_progress"}},
			{version: 5, schema: "scim", tables: []string{"connection_delete_organization_acknowledgements"}},
			{version: 6, schema: "scim", tables: []string{"connection_delete_hold_decisions"}},
			{version: 7, schema: "scim", tables: []string{"connection_delete_verifier_dispositions"}, constraints: []string{"connections.connections_verifier_required_check"}},
			{version: 9, schema: "scim", tables: []string{"connection_delete_mapping_dispositions"}},
			{version: 10, schema: "scim", tables: []string{"connection_delete_external_id_progress"}},
			{version: 11, schema: "scim", columns: []string{"bulk_children.deletion_settlement_command_id"}},
			{version: 13, schema: "scim", tables: []string{"connection_delete_bulk_preparation_progress"}},
		})
}

func ensureSCIMSharedPreparationDispositionHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, []migrations.Migration, error) {
	// This is the exact already-published shared allocation used by password-
	// change/signup input anonymization. A second namespace would reapply DDL.
	base := kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}
	full, err := (kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 5200, ValidationVersion: 5201}).Load(ctx)
	if err != nil {
		return nil, nil, err
	}
	wanted := full[len(full)-2:]
	for _, installed := range catalog {
		if installed.namespace != scimSharedPreparationDispositionHistory {
			continue
		}
		if len(installed.history) < len(wanted) || !slices.Equal(installed.history[:len(wanted)], wanted) ||
			installed.owners[5200] != "identity/postgres" || installed.owners[5201] != "identity/postgres" {
			return nil, nil, identity.InvalidInputError{Field: "reference_scim_connection_deletion_migrations"}
		}
		return catalog, full, nil
	}
	history := migrationHistory{
		namespace: scimSharedPreparationDispositionHistory, history: slices.Clone(wanted),
		owners: map[migrations.Version]ModuleID{5200: "identity/postgres", 5201: "identity/postgres"},
		guards: []migrationGuard{{version: 5200, schema: "identity", columns: []string{"request_key_mappings.request_preparation_erased_by"}, constraints: []string{"request_key_mappings.identity_request_preparation_disposition_shape"}}},
	}
	return append(slices.Clone(catalog), history), full, nil
}

func scimStandalonePreparationMigrationHistory(ctx context.Context, disposition []migrations.Migration) (migrationHistory, error) {
	provenance := kernel.SCIMStandalonePreparationProvenanceMigrationSource{
		Base: fixedMigrationSource(disposition), Version: 5300, ValidationVersion: 5301, IndexVersion: 5302,
	}
	unstarted := kernel.SCIMStandaloneUnstartedPreparationMigrationSource{Base: provenance, Version: 5303, ValidationVersion: 5304}
	full, err := (kernel.SCIMStandalonePreparationLegacyPresenceMigrationSource{Base: unstarted, Version: 5305}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	return scimDeletionNativeMigrationHistory(ctx, SCIMStandalonePreparationMigrationNamespace, "identity/postgres",
		[]migrations.Source{fixedMigrationSource(full[len(disposition):])},
		[]migrationGuard{
			{version: 5300, schema: "identity", columns: []string{"request_key_mappings.scim_preparation_organization_id", "request_key_mappings.scim_preparation_provider_id", "request_key_mappings.scim_preparation_connection_id", "request_key_mappings.scim_preparation_profile", "request_key_mappings.scim_preparation_policy_version"}},
			{version: 5302, schema: "identity", tables: []string{"identity_scim_preparation_live_scope"}},
			{version: 5303, schema: "identity", columns: []string{"identity_command_id_claims.scim_preparation_retired_by"}},
			{version: 5305, schema: "identity", tables: []string{"identity_scim_preparation_legacy_presence"}},
		})
}

func scimDeletionNativeMigrationHistory(ctx context.Context, namespace string, owner ModuleID, sources []migrations.Source, guards []migrationGuard) (migrationHistory, error) {
	history := migrationHistory{namespace: namespace, owners: map[migrations.Version]ModuleID{}, guards: guards,
		nativeOnly: true, nativeAfterReference: true}
	for _, source := range sources {
		steps, err := source.Load(ctx)
		if err != nil {
			return migrationHistory{}, err
		}
		for _, step := range steps {
			if len(history.history) != 0 && step.Version() <= history.history[len(history.history)-1].Version() {
				return migrationHistory{}, identity.InvalidInputError{Field: "reference_scim_connection_deletion_migrations"}
			}
			history.history = append(history.history, step)
			history.owners[step.Version()] = owner
		}
	}
	return history, nil
}

func requireSCIMDeletionHistories(ctx context.Context, catalog []migrationHistory, namespaces ...string) error {
	if ctx == nil {
		return identity.InvalidInputError{Field: "reference_scim_connection_deletion_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, namespace := range namespaces {
		if !slices.ContainsFunc(catalog, func(history migrationHistory) bool {
			return history.namespace == namespace && len(history.history) != 0
		}) {
			return identity.InvalidInputError{Field: "reference_scim_connection_deletion_migrations"}
		}
	}
	return nil
}

func appendExactSCIMDeletionHistory(catalog []migrationHistory, wanted migrationHistory) ([]migrationHistory, error) {
	for _, selected := range catalog {
		if selected.namespace != wanted.namespace {
			continue
		}
		if !slices.Equal(selected.history, wanted.history) || selected.nativeOnly != wanted.nativeOnly ||
			selected.nativeAfterReference != wanted.nativeAfterReference {
			return nil, identity.InvalidInputError{Field: "reference_scim_connection_deletion_migrations"}
		}
		for version, owner := range wanted.owners {
			if selected.owners[version] != owner {
				return nil, identity.InvalidInputError{Field: "reference_scim_connection_deletion_migrations"}
			}
		}
		return catalog, nil
	}
	return append(slices.Clone(catalog), wanted), nil
}
