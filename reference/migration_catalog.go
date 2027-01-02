package reference

import (
	"context"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
)

// Module ownership is distinct from physical ledger ownership. The shared
// history retains its original allocation; independent owners retain theirs.
type migrationHistory struct {
	namespace string
	history   []migrations.Migration
	owners    map[migrations.Version]ModuleID
	guards    []migrationGuard
	preflight string // native fresh-install policy; never exposed as executable SQL
	// nativeOnly requires the entire history to be installed by its native
	// runner. A transactional Reference command must not skip into its suffix.
	nativeOnly bool
	// nativeAfterReference keeps a required native-only successor visible to
	// readiness without blocking the transactional predecessor it depends on.
	nativeAfterReference bool
	// activationBoundary must be planned separately from this history's expansion.
	activationBoundary migrations.Version
	// variants are the closed set of complete legacy histories a database may
	// already hold for this namespace in place of history. Discovery resolves
	// to the one variant whose steps the ledger matches exactly (version, name
	// and checksum); any other ledger stays compared against history and is
	// refused. New databases always install history.
	variants []migrationVariant
}

// migrationVariant is one accepted legacy history. It applies only to a
// ledger that already holds at least its first held steps, so variants that
// share a legacy prefix never match the same ledger.
type migrationVariant struct {
	steps []migrations.Migration
	held  int
	// remap moves owners and guards of history versions that this variant
	// installs at another version.
	remap map[migrations.Version]migrations.Version
}

// resolve returns the history a ledger is evaluated against: history itself
// when its records fit it, otherwise the single accepted variant whose
// leading steps equal every record exactly. Ambiguity or no match keeps
// history, so the mismatch is reported as drift and refused.
func (h migrationHistory) resolve(records []migrations.Record) migrationHistory {
	if len(h.variants) == 0 || recordsFit(h.history, records) {
		return h
	}
	var matched *migrationVariant
	for i := range h.variants {
		variant := &h.variants[i]
		if len(records) < variant.held || !recordsFit(variant.steps, records) {
			continue
		}
		if matched != nil {
			return h
		}
		matched = variant
	}
	if matched == nil {
		return h
	}
	h.history, h.variants = matched.steps, nil
	if len(matched.remap) != 0 {
		owners := make(map[migrations.Version]ModuleID, len(h.owners))
		for version, owner := range h.owners {
			if moved, ok := matched.remap[version]; ok {
				version = moved
			}
			owners[version] = owner
		}
		guards := slices.Clone(h.guards)
		for i := range guards {
			if moved, ok := matched.remap[guards[i].version]; ok {
				guards[i].version = moved
			}
		}
		h.owners, h.guards = owners, guards
	}
	return h
}

// recordsFit reports whether records are exactly the leading steps of
// history, in order, by version, name and checksum.
func recordsFit(history []migrations.Migration, records []migrations.Record) bool {
	if len(records) > len(history) {
		return false
	}
	for i, r := range records {
		m := history[i]
		if r.Version() != m.Version() || r.Name() != m.Name() || r.Checksum() != m.Checksum() {
			return false
		}
	}
	return true
}

// Reference's command runner cannot execute this optional concurrent index.
// Retain the published step in the same history so validation still checks its
// identity, checksum and dirty state if installed via the capability runner.
func (h migrationHistory) executesInReference(step migrations.Migration) bool {
	return !h.nativeOnly && !(h.namespace == "identity_capability" && step.Version() == 8 &&
		step.Name() == "privacy_download_supersession_candidates" && step.TransactionMode() == migrations.TransactionModeNone)
}

type migrationGuard struct {
	version     migrations.Version
	schema      string
	tables      []string
	roles       []string
	columns     []string // table.column; only columns first introduced by this step
	functions   []string
	constraints []string // table.constraint; only constraints introduced by this step
	// triggers must be attached, enabled for ordinary sessions, unconditional
	// (no WHEN clause or arguments) and still call their guard function with
	// their timing, events and UPDATE OF columns; a dropped, disabled,
	// replica-only, conditional or repointed trigger is not ready.
	triggers []migrationTrigger
	// constraintValue distinguishes a new allowance when the native migration
	// deliberately reuses an existing CHECK name instead of creating an object.
	constraintValue string
	// readinessOnly guards are checked for presence at readiness and as
	// collision guards by ReferenceMigrationCheck, which holds no command
	// session. Apply's discovery skips them: under a retained command session
	// it would read constraints through another pool connection, which a
	// single-connection pool cannot provide. An unrecorded replacement found
	// there is left to the staged clock-lead swap, whose expand must verify an
	// existing replacement instead of accepting it by name.
	readinessOnly bool
}

// migrationTrigger is one guard trigger a step installs on a table in the
// guard's schema. Function names a function in that schema unless qualified.
type migrationTrigger struct {
	table, name, function string
	before                bool
	row                   bool
	insert, update, del   bool
	truncate              bool
	columns               []string // UPDATE OF columns, if the step names any
	// when is the trigger's WHEN condition exactly as pg_get_triggerdef
	// deparses it; empty for an unconditional trigger.
	when string
}

// PostgreSQL pg_trigger.tgtype bits.
const (
	triggerTypeRow      = 1 << 0
	triggerTypeBefore   = 1 << 1
	triggerTypeInsert   = 1 << 2
	triggerTypeDelete   = 1 << 3
	triggerTypeUpdate   = 1 << 4
	triggerTypeTruncate = 1 << 5
)

// readinessIdentity is the exact catalog identity readiness compares:
// schema.table.trigger|function|tgtype|sorted UPDATE OF columns.
func (t migrationTrigger) readinessIdentity(schema string) string {
	function := t.function
	if !strings.Contains(function, ".") {
		function = schema + "." + function
	}
	kind := 0
	for _, bit := range []struct {
		set bool
		v   int
	}{{t.row, triggerTypeRow}, {t.before, triggerTypeBefore}, {t.insert, triggerTypeInsert}, {t.del, triggerTypeDelete}, {t.update, triggerTypeUpdate}, {t.truncate, triggerTypeTruncate}} {
		if bit.set {
			kind |= bit.v
		}
	}
	columns := slices.Clone(t.columns)
	slices.Sort(columns)
	identity := schema + "." + t.table + "." + t.name + "|" + function + "|" + strconv.Itoa(kind) + "|" + strings.Join(columns, ",")
	// An unconditional trigger keeps its identity, so its digest is unchanged.
	if t.when != "" {
		identity += "|when=" + t.when
	}
	return identity
}

func (s StoreSet) migrationCatalog(ctx context.Context) ([]migrationHistory, error) {
	if s.state.productionProxyHistory != nil {
		if err := requireUniqueMigrationNamespaces(s.state.productionProxyHistory); err != nil {
			return nil, err
		}
		return s.state.productionProxyHistory, ctx.Err()
	}
	catalog, err := s.baseMigrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	// The lifecycle composition ledger is part of every graph's identity
	// catalog: every Initialize records what it composes. It follows the
	// shared history it depends on, ahead of the independent owners.
	if s.state.features != nil && s.state.features.lifecycleComposition != nil {
		composition, err := userAnonymizationCompositionHistory()
		if err != nil {
			return nil, err
		}
		catalog = slices.Insert(catalog, 1, composition)
	}
	catalog, err = s.velocityPublicationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.canonicalSessionLifecycleMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.canonicalOwnerLifecycleMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.canonicalSessionCacheMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionFamilyCacheMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneSignupNormalizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.firstPasswordMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.usernameMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneSigninMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneOTPSigninMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneRemovalMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneChangeMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phonePasswordResetMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.otpActiveMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.anonymousMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.passkeyMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.organizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.organizationRoleProjectionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.impersonationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionDeviceMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionRevokeSetMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.rotationSnapshotAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminSessionRevokeMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminSessionRevokeAllMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.privacyArchiveHoldMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.apiKeyMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthUserAPIKeyExchangeMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthOrganizationAPIKeyExchangeMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.socialOAuthMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.enterpriseOIDCMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.enterpriseOAuth2MigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.enterpriseSAMLMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	// Social logout expands the same session_revocations CHECK, so it follows
	// every enterprise logout expansion and names the last one as predecessor.
	catalog, err = s.socialLogoutMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oneTapMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionTransferMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionBearerIssuanceMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionAccountSetMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.organizationSelectionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.teamSelectionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.organizationSelectionAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.sessionLastLoginMethodMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.localePreferenceMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.directorySyncMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderUpdateMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoDomainVerificationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderCredentialsMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDisableMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderEnableMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderRegisterOIDCMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderRegisterOAuthMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderRegisterSAMLMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.scimBulkMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.managedSCIMReadMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthDeviceMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthConfidentialOIDCMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthSessionAccessMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.globalAuthorityAdvanceMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if f := s.state.features; f != nil && f.migrations.requiredSSO {
		catalog, err = requiredSSOMigrationCatalog(ctx, catalog, f.migrations.passwordSigninSchema)
		if err != nil {
			return nil, err
		}
	}
	catalog, err = s.ssoProviderInventoryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoRecoveryAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoPreAuthAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoOrganizationDeletionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneResetSuppressionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.scimDeletionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.trustedDeviceUseMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.securityKeySessionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneOTPTOTPMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.organizationMFAPasswordMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if s.state.features == nil {
		return catalog, nil
	}
	// Legacy SCIM sources build their own suffixes from projection v1..v3.
	// Append the optional epoch only after every such consumer has composed.
	catalog, err = appendDirectoryUserPreviewEpochCatalog(ctx, catalog, s.state.features.directoryInventoryPreviewEpochPhase())
	if err != nil {
		return nil, err
	}
	// Output migrations preserve preparation predicates already in this
	// catalog. Install them after every selected predecessor that owns them.
	catalog, err = s.userAnonymizationMFAMaterialMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationMFAOutputMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthFirstPasswordMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	// This native purpose expansion retains every selected revocation
	// predecessor and must follow the histories that can replace its CHECK.
	catalog, err = s.ssoProviderDeletionSessionMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionSessionCacheMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionSCIMMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionSCIMOrganizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionAuthorizationCacheMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionOIDCCredentialMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoProviderDeletionFinalizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.phoneSignupMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminMFAResetMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.socialSignupMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminAuthorizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminUserDeleteMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminPasswordSetMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.credentialCompromiseMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oneTapSignupMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.emailOTPResetMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.securityKeyMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.webauthnUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = adminMFARecoveryIssueMigrationCatalog(ctx, catalog, s.state.config.Schema, s.state.features.retainAdminMFARecoveryIssueHistory)
	if err != nil {
		return nil, err
	}
	// In a composed graph every MFA owner counts pending OTP factors exactly
	// when OTP storage is installed; a mismatch would under-count or read
	// absent storage.
	if s.state.features.composed && slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_mfa_otp" }) != s.state.features.otpFactorStorage {
		return nil, identity.InvalidInputError{Field: "reference_mfa_factor_profiles"}
	}
	catalog, err = s.abortedPasswordPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.resetCompletionDeclarationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.expiredRequestInputMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.adminPasswordSetExpiryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if err := requireUserAnonymizationOwnerChainOrder(catalog); err != nil {
		return nil, err
	}
	// OAuth MFA session records extend the record CHECK every expansion above
	// installed, so they follow all of them and precede the clock lead.
	catalog, err = s.socialMFAMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if err := requireMFACompletionCounters(s.state.features, catalog); err != nil {
		return nil, err
	}
	// The MFA clock lead replaces whichever record CHECK the histories above
	// installed last in its session schema, so it follows every one of them.
	catalog, err = s.mfaClockLeadMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if err := requireUniqueMigrationNamespaces(catalog); err != nil {
		return nil, err
	}
	return withHistoryTriggerGuards(catalog), nil
}

// requireUniqueMigrationNamespaces refuses a catalog that selects one native
// ledger namespace twice. That is a composition defect, not an outage: the
// native runner would refuse the command with ErrInvalidConfig on every retry.
func requireUniqueMigrationNamespaces(catalog []migrationHistory) error {
	seen := make(map[string]struct{}, len(catalog))
	for _, h := range catalog {
		if _, duplicate := seen[h.namespace]; duplicate {
			return identity.InvalidInputError{Field: "reference_migration_namespace"}
		}
		seen[h.namespace] = struct{}{}
	}
	return nil
}

func (s StoreSet) baseMigrationCatalog(ctx context.Context) ([]migrationHistory, error) {
	history, err := s.MigrationSource().Load(ctx)
	if err != nil {
		return nil, err
	}
	shared := migrationHistory{history: history, owners: make(map[migrations.Version]ModuleID), guards: []migrationGuard{
		{version: 1, schema: "identity"}, {version: 1000, schema: s.state.config.Schema},
	}}
	shared.guards = append(shared.guards, sharedSuffixGuards(s.state.config.Schema)...)
	shared.guards = append(shared.guards, sharedTriggerGuards()...)
	if s.state.features != nil && s.state.features.migrations.magicTOTP && s.state.features.verificationSessionLineage != VerificationBeforeMFA {
		shared.guards = append(shared.guards, migrationGuard{version: 1019, schema: "identity", columns: []string{"commands.preparation_declaration"}})
	}
	for _, step := range history {
		v := step.Version()
		var owner ModuleID
		switch {
		case v <= 9 || v >= 1012 && v <= 1019:
			owner = "identity/postgres"
		case v >= 1000 && v <= 1011:
			owner = "identity/risk/postgres"
		case v >= 1100 && v <= 1103 || v == 1400:
			owner = "identity/otp/postgres"
		case v >= 1200 && v <= 1210 || v >= 1410 && v <= 1417 || v == sessionRefreshMigrationVersion:
			owner = "identity/session/postgres"
		case v >= 1250 && v <= 1260:
			owner = "identity/delivery/postgres"
		case v == deliveryNotificationRetryMigrationVersion:
			owner = "identity/delivery/postgres"
			shared.guards = append(shared.guards, migrationGuard{version: v, schema: "identity",
				tables: []string{"identity_delivery_notification_retry"}, columns: []string{"delivery_reconciliation_checkpoints.retry_not_before"}})
		case v == 1300:
			owner = "authorization/postgres"
		default:
			return nil, identity.InvalidInputError{Field: "reference_catalog"}
		}
		shared.owners[v] = owner
	}
	catalog := []migrationHistory{shared}
	clockLead, err := s.riskClockLeadMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, clockLead)
	if s.state.durable {
		steps, err := (riskpg.DurableCounterMigrationSource{Schema: s.state.config.Schema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_durable_admission", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/risk/postgres"}, guards: []migrationGuard{{version: 1, schema: s.state.config.Schema, tables: []string{"durable_counter_scopes", "durable_counter_keys", "durable_counter_windows", "durable_counter_aliases", "durable_counter_attempts"}}}})
		prune, err := durableCounterPruneSource(s.state.config.Schema).Load(ctx)
		if err != nil {
			return nil, err
		}
		// The retention column and legacy_through are transactional; the two
		// prune indexes build concurrently and are applied separately.
		catalog = append(catalog, migrationHistory{namespace: DurableCounterPruneMigrationNamespace, history: prune[:2],
			owners: map[migrations.Version]ModuleID{2101: "identity/risk/postgres", 2102: "identity/risk/postgres"},
			guards: []migrationGuard{{version: 2101, schema: s.state.config.Schema, columns: []string{"durable_counter_attempts.recorded_at"}}, {version: 2102, schema: s.state.config.Schema, tables: []string{"durable_counter_retention"}}}})
	}
	if s.state.httpRate != nil || s.state.features != nil && s.state.features.oauthDevice != nil {
		// Keep the native owner's version/SQL and an independent ledger. Enabling
		// admission later must not rewrite an already-applied identity prefix.
		native := ratepg.SchemaMigration()
		step, err := migrations.NewMigration(migrations.Version(native.Version), native.Name, migrations.TransactionModeDefault, native.Up, native.Down)
		if err != nil {
			return nil, err
		}
		owned := migrationHistory{namespace: "identity_http_rate", history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{step.Version(): "rate-limit/postgres"}, guards: []migrationGuard{{version: step.Version(), schema: "public", tables: []string{"rate_limit_states", "rate_limit_states_expires_at_idx"}}}}
		retainAtomic := s.state.httpRate != nil && s.state.httpRate.atomicAdmission
		if f := s.state.features; f != nil {
			retainAtomic = retainAtomic || f.httpEmailOTPReset != nil
			retainAtomic = retainAtomic || f.adminSessionList != nil || f.adminSessionRevoke != nil || f.adminSessionRevokeAll != nil || f.apiKeyDeleteExpired != nil ||
				f.ssoProviderUpdate != nil && f.ssoProviderUpdate.admin != nil ||
				f.ssoDomainVerification != nil && f.ssoDomainVerification.admin != nil ||
				f.httpSSOProviderCredentials != nil || f.httpSSOProviderDeletion != nil ||
				f.ssoProviderDisable != nil && f.ssoProviderDisable.admin != nil ||
				f.ssoProviderEnable != nil && f.ssoProviderEnable.admin != nil ||
				f.ssoProviderRegisterOIDC != nil && f.ssoProviderRegisterOIDC.admin != nil ||
				f.ssoProviderRegisterOAuth != nil && f.ssoProviderRegisterOAuth.admin != nil ||
				f.ssoProviderRegisterSAML != nil && f.ssoProviderRegisterSAML.admin != nil ||
				f.ssoEnforcementUpdate != nil && f.ssoEnforcementUpdate.admin != nil ||
				f.ssoBreakGlassIssue != nil && f.ssoBreakGlassIssue.admin != nil ||
				f.httpSSOBreakGlassConsume != nil && f.httpSSOBreakGlassConsume.admin != nil ||
				f.auditPolicyHTTP != nil || f.auditLegalHoldHTTP != nil || f.auditGetHTTP != nil || f.auditListHTTP != nil || f.auditSearchHTTP != nil || f.archiveHoldHTTP != nil ||
				f.httpMFAActiveStepUp != nil || f.httpMFAOTPActiveStepUp != nil || f.httpMFATrustedDeviceRevoke != nil || f.httpAdminMFARecoveryIssue != nil || f.httpAdminMFAReset != nil ||
				f.httpPhoneSignup != nil ||
				f.httpFirstPassword != nil && f.httpFirstPassword.oauth ||
				f.session != nil && (f.session.transferHistory != nil || f.session.bearerIssuanceHistorySchema != "") ||
				f.httpSession != nil && f.httpSession.accountSelection != nil ||
				f.impersonation != nil && f.impersonation.admin != nil ||
				f.userStatusAdministration != nil && f.userStatusAdministration.http != nil ||
				f.socialOAuth != nil && f.socialOAuth.unlinkHTTP != nil
		}
		managedSCIM := s.state.features != nil && (s.state.features.httpManagedSCIMCreate != nil || s.state.features.httpManagedSCIMUsers != nil || s.state.features.httpManagedSCIMConnectionReconcile != nil)
		if retainAtomic || managedSCIM || s.state.features != nil && (s.state.features.scimBulk != nil || s.state.features.httpAPIKey != nil || s.state.features.httpOrganization != nil && (s.state.features.httpOrganization.admin != nil || s.state.features.httpOrganization.secret != nil) || s.state.features.httpAnonymous != nil && s.state.features.httpAnonymous.secret != nil || s.state.features.httpUsername != nil && s.state.features.httpUsername.rate != nil || s.state.features.httpPasswordReset != nil || s.state.features.httpPhonePasswordReset != nil || s.state.features.httpRegistrationVerification != nil || s.state.features.httpPasswordVerification != nil || s.state.features.httpPasswordChange != nil || s.state.features.httpEmailRequests != nil && s.state.features.httpEmailRequests.secret != nil || s.state.features.httpEmailOTPVerification != nil || s.state.features.httpEmailSignin != nil && s.state.features.httpEmailSignin.checkRate != nil || s.state.features.httpPhoneVerification != nil || s.state.features.httpPhoneRemoval != nil || s.state.features.httpPhoneChange != nil || s.state.features.httpMagicLink != nil && s.state.features.httpMagicLink.config.Consume || s.state.features.httpPasskey != nil && (s.state.features.httpPasskey.secret != nil || s.state.features.httpPasskey.verification != nil)) {
			native := ratepg.AtomicSchemaMigration()
			atomic, err := migrations.NewMigration(migrations.Version(native.Version), native.Name, migrations.TransactionModeDefault, native.Up, native.Down)
			if err != nil {
				return nil, err
			}
			owned.history = append(owned.history, atomic)
			owned.owners[atomic.Version()] = "rate-limit/postgres"
			owned.guards = append(owned.guards, migrationGuard{version: atomic.Version(), schema: "public", tables: []string{"rate_limit_atomic_commands"}})
		}
		catalog = append(catalog, owned)
	}
	if s.state.features == nil || s.state.features.providerDiscovery != nil {
		return catalog, nil
	}
	if s.state.features.oauthWorkload != nil {
		return s.oauthWorkloadMigrationCatalog(ctx, catalog)
	}
	c := s.state.features.migrations
	if c.signinSchema == "" && c.passwordSigninSchema != "" {
		c.signinSchema = c.passwordSigninSchema
	}
	browserHistory := s.state.features.session != nil && s.state.features.session.ssoRecoveryPreAuthAnonymization
	if browserHistory && c.sessionSchema != s.state.features.session.ssoRecoveryHistorySchema {
		return nil, identity.InvalidInputError{Field: "reference_sso_preauth_history_schema"}
	}
	if c.preauthIssue || browserHistory {
		// Initiation and consuming Signin are independently selectable. A later
		// shared-ledger allocation would prevent enabling earlier Signin steps
		// on an initiation-first deployment. Native namespaces retain one global
		// command/lock owner without rewriting the original shared history.
		steps, err := (sessionpg.PreAuthIssueMigrationSource{Schema: c.sessionSchema, Version: 1420}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_preauth", history: steps,
			owners: map[migrations.Version]ModuleID{1420: "identity/session/postgres"},
			guards: []migrationGuard{{version: 1420, schema: c.sessionSchema, tables: []string{"preauth_issuances"}}}})
	}
	catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1100, schema: c.otpSchema},
		migrationGuard{version: 1250, schema: "identity", tables: []string{"delivery_intents"}},
		migrationGuard{version: 1300, schema: "public", tables: []string{"authorization_subject_authorities"}})
	catalog[0].guards = append(catalog[0].guards,
		migrationGuard{version: 1101, schema: c.otpSchema, tables: []string{"lockout_key_binding", "lockouts", "otp_lockout_expiry"}, functions: []string{"guard_lockout", "guard_lockout_key"}},
		migrationGuard{version: 1102, schema: c.otpSchema, tables: []string{"send_families"}, functions: []string{"guard_send_family"}},
		migrationGuard{version: 1103, schema: c.otpSchema, tables: []string{"otp_issuance_family_live", "otp_issuance_family_reserved", "otp_legacy_issuance_live", "otp_legacy_issuance_reserved"}, columns: []string{"challenges.send_family_digest"}, functions: []string{"guard_issuance_family"}},
		migrationGuard{version: 1201, schema: c.sessionSchema, tables: []string{"preauth_transactions", "preauth_expiry_order"}})
	if !c.standalonePasskey {
		// Every public send service requires decoy storage at Initialize. It
		// keeps its own ledger so enabling it never rewrites the OTP prefix.
		steps, err := (otppg.DecoyChallengeMigrationSource{Schema: c.otpSchema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_otp_decoy", history: steps,
			owners: map[migrations.Version]ModuleID{1: "identity/otp/postgres"},
			guards: []migrationGuard{{version: 1, schema: c.otpSchema, tables: []string{"otp_decoy_purge_cursors"}, columns: []string{"challenges.decoy"}, functions: []string{"guard_otp_decoy_challenge"}}}})
	}
	if c.sessionSchema != "" {
		catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1200, schema: c.sessionSchema})
	}
	if c.authenticatedSchema != "" && c.authenticatedSchema != c.sessionSchema {
		catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1210, schema: c.authenticatedSchema})
	}
	if c.signinSchema != "" || s.state.features.email != nil && (s.state.features.email.otpVerification != nil || s.state.features.email.otpChange != nil) {
		catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1400, schema: c.otpSchema, columns: []string{"challenges.consumer_envelope", "challenges.consumer_owner", "challenges.consumer_record_requirement", "challenges.consumer_subject_requirement"}, functions: []string{"guard_original_custody"}})
	}
	if c.signinSchema != "" {
		catalog[0].guards = append(catalog[0].guards,
			migrationGuard{version: 1411, schema: c.signinSchema, tables: []string{"family_revocations"}},
			migrationGuard{version: 1412, schema: c.signinSchema, tables: []string{"session_issuances"}})
		if c.signinSchema != c.sessionSchema && c.signinSchema != c.authenticatedSchema {
			catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1410, schema: c.signinSchema})
		}
		if c.standalonePasskey {
			// The common native record-format prefix ends at OTPIssue version
			// 1416's v2 CHECK. No PasswordSignin owner contributes its v3 suffix.
			catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1416, schema: c.signinSchema, constraints: []string{"session_issuances.session_issuances_purpose_v2"}})
		}
	}
	if c.singleSessionRevocation {
		catalog[0].guards = append(catalog[0].guards, migrationGuard{version: 1417, schema: c.signinSchema, tables: []string{"session_revocations"}})
	}
	if c.sessionRotation {
		catalog[0].guards = append(catalog[0].guards, migrationGuard{version: sessionRefreshMigrationVersion, schema: c.signinSchema,
			tables:    []string{"retired_tokens", "session_rotations", "token_claims"},
			functions: []string{"claim_session_digest", "guard_token_claim", "require_retired_digest"}})
	}
	catalog, err = infrastructureMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if c.resetSchema != "" {
		reset, err := passwordResetMigrationCatalog(ctx, shared.history, c.resetSchema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, reset...)
	}
	if c.passwordSigninSchema != "" {
		// Password material has one physical owner shared with reset. Selecting
		// either workflow first must leave its installed checksums unchanged.
		if c.resetSchema == "" {
			steps, err := (passwordpg.MigrationSource{}).Load(ctx)
			if err != nil {
				return nil, err
			}
			owned := migrationHistory{namespace: "identity_password", history: steps, owners: make(map[migrations.Version]ModuleID), guards: []migrationGuard{{version: 1, schema: "identity_password"}}}
			for _, step := range steps {
				owned.owners[step.Version()] = "identity/password/postgres"
			}
			catalog = append(catalog, owned)
		}
		steps, err := (sessionpg.PasswordSigninMigrationSource{Schema: c.passwordSigninSchema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_password_session", history: steps,
			owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
			guards: []migrationGuard{{version: 1, schema: c.passwordSigninSchema, constraints: []string{"session_issuances.session_issuances_purpose_v3"}}}})
	}
	if s.state.features.passwordSignup != nil {
		catalog, err = passwordSignupMigrationCatalog(ctx, catalog, s.state.config.Schema)
		if err != nil {
			return nil, err
		}
	} else if s.state.features.phoneSignup != nil {
		catalog, err = registrationKernelMigrationCatalog(ctx, catalog, s.state.config.Schema)
		if err != nil {
			return nil, err
		}
	}
	// Signup and reset share the existing history; either may select it alone.
	if c.captchaSchema != "" {
		catalog, err = passwordSignupCaptchaMigrationCatalog(ctx, catalog, c.captchaSchema)
		if err != nil {
			return nil, err
		}
		captchaLead, err := captchaClockLeadMigrationHistory(ctx, c.captchaSchema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, captchaLead)
	}
	if c.otpSigninFactors {
		catalog, err = emailOTPFactorMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if e := s.state.features.email; e != nil {
		catalog, err = emailMigrationCatalog(ctx, catalog, s.state.config.Schema, e.verification != nil || e.change != nil || e.removal != nil, e.change != nil)
		if err != nil {
			return nil, err
		}
		if e.removal != nil {
			catalog, err = emailRemovalMigrationCatalog(ctx, catalog)
			if err != nil {
				return nil, err
			}
		}
		if e.otpVerification != nil || e.otpChange != nil {
			catalog, err = emailOTPFactorMigrationCatalog(ctx, catalog)
			if err != nil {
				return nil, err
			}
		}
	}
	if s.state.features.passwordChange != nil {
		catalog, err = passwordChangeMigrationCatalog(ctx, catalog, c.passwordSigninSchema)
		if err != nil {
			return nil, err
		}
	}
	if s.state.features.magicRequest != nil {
		catalog, err = magicLinkMigrationCatalog(ctx, catalog, c.magicSessionSchema, c.magicMFAChallenge)
		if err != nil {
			return nil, err
		}
		if c.magicSignup {
			catalog, err = magicLinkSignupMigrationCatalog(ctx, catalog)
			if err != nil {
				return nil, err
			}
		}
		if c.magicTOTP {
			catalog, err = magicLinkTOTPRequiredMigrations(ctx, catalog, c.magicSessionSchema, s.state.config.Schema, s.state.features.verificationSessionLineage == VerificationBeforeMFA)
			if err != nil {
				return nil, err
			}
		}
	}
	if u := s.state.features.username; u != nil && u.signup != nil && !(s.state.features.magicRequest != nil && c.magicSignup) {
		// Install the retained registration/factor-purpose predecessor before
		// later MFA history, without enabling a magic-link service. Username's
		// final superset must never be replaced by this older suffix afterward.
		catalog, err = magicLinkSignupMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if c.passwordMFA {
		catalog, err = passwordTOTPMigrationCatalog(ctx, catalog, c.passwordSigninSchema, s.state.config.Schema, c.passwordTOTP || c.passwordRecovery || c.passwordOTP || c.passwordSecurityKey, s.state.features.verificationSessionLineage == VerificationBeforeMFA)
		if err != nil {
			return nil, err
		}
		phone := s.state.features.phoneSignin
		if s.state.features.passwordTOTP.issuesTrustedDevices() || phone != nil && phone.totp.issuesTrustedDevices() {
			catalog, err = passwordTOTPTrustedDeviceMigrationCatalog(ctx, catalog)
			if err != nil {
				return nil, err
			}
		}
		if c.passwordRecovery || c.passwordOTP {
			catalog, err = recoveryCompletionMigrationCatalog(ctx, catalog, c.passwordSigninSchema, s.state.config.Schema, s.state.features.email != nil && s.state.features.email.change != nil)
			if err != nil {
				return nil, err
			}
		}
		if c.passwordOTP {
			catalog, err = passwordOTPMigrationCatalog(ctx, catalog, c.passwordSigninSchema, s.state.config.Schema)
			if err != nil {
				return nil, err
			}
		} else if s.state.features.mfaOTPEnrollment != nil {
			// Installs OTP factor storage: keep StoreConfiguration.installsOTPFactorStorage in step.
			factors, err := mfaOTPFactorHistory(ctx, catalog, false)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, factors)
		}
		catalog, err = s.activeStepUpMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
		return s.verificationSigninMigrationCatalog(ctx, catalog)
	}
	if s.state.features.mfaEnrollment != nil || s.state.features.mfaOTPEnrollment != nil {
		catalog, err = mfaEnrollmentMigrationCatalog(ctx, catalog, s.state.config.Schema)
		if err != nil {
			return nil, err
		}
		if s.state.features.mfaOTPEnrollment != nil {
			// Installs OTP factor storage: keep StoreConfiguration.installsOTPFactorStorage in step.
			factors, err := mfaOTPFactorHistory(ctx, catalog, false)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, factors)
		}
		catalog, err = s.activeStepUpMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
		return s.verificationSigninMigrationCatalog(ctx, catalog)
	}
	return s.verificationSigninMigrationCatalog(ctx, catalog)
}

func (g migrationGuard) exists(ctx context.Context, s *storeState) (bool, error) {
	var exists bool
	// Catalog presence is discovery metadata, not migration DDL. Empty schemas
	// collide too. Tables-only owners must not claim the shared public namespace.
	err := s.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname=$1 AND $2::boolean)
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=ANY($3::text[]))
	 OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=ANY($4::text[]))
	 OR EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT a.attisdropped AND (c.relname::text||'.'||a.attname::text)=ANY($5::text[]))
	 OR EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 AND p.proname=ANY($6::text[]))
	 OR EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND (c.relname::text||'.'||k.conname::text)=ANY($7::text[]) AND ($8::text='' OR position($8::text IN pg_catalog.pg_get_constraintdef(k.oid))>0))
	 OR EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT t.tgisinternal AND (c.relname::text||'.'||t.tgname::text)=ANY($9::text[]))`, g.schema, len(g.tables) == 0 && len(g.columns) == 0 && len(g.functions) == 0 && len(g.constraints) == 0 && len(g.triggers) == 0, g.tables, g.roles, g.columns, g.functions, g.constraints, g.constraintValue, g.triggerNames()).Scan(&exists)
	return exists, err
}

func (g migrationGuard) triggerNames() []string {
	names := make([]string, 0, len(g.triggers))
	for _, t := range g.triggers {
		names = append(names, t.table+"."+t.name)
	}
	return names
}

// Keep this independent suffix last: older MFA counter migrations replace the
// same CHECKs and would otherwise remove remembered-device capability support.
func (s StoreSet) trustedDeviceUseCounterMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	steps, err := (riskpg.TrustedDeviceUseCounterMigrationSource{Schema: s.state.config.Schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_mfa_trusted_device_use_counters", history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/risk/postgres", 2: "identity/risk/postgres", 3: "identity/risk/postgres"},
		guards: []migrationGuard{
			{version: 1, schema: s.state.config.Schema, constraints: []string{"counter_windows.counter_windows_trusted_device_use_v1", "counter_snapshots.counter_snapshots_trusted_device_use_v1"}},
			{version: 3, schema: s.state.config.Schema, constraints: []string{"counter_windows.counter_windows_dimension_check"}, constraintValue: "identity.mfa.trusted-device-use"},
		},
	}), nil
}

// All profiles consume the same immutable audit/outbox sources and guards.
// Selecting another profile must not create another installation authority.
func infrastructureMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	for _, source := range []struct {
		owner     ModuleID
		namespace string
		files     fs.FS
		guard     migrationGuard
	}{
		{"audit/postgres", "audit", auditpg.Migrations(), migrationGuard{version: 1, schema: "audit", roles: []string{"audit_writer", "audit_reader", "audit_retention"}}},
		{"outbox/postgres", "outbox", outboxpg.Migrations(), migrationGuard{version: 1, schema: "public", tables: []string{"outbox_messages", "outbox_replay_audit"}}},
		{"outbox/postgres/identity", "identity_outbox", lifecyclepg.Migrations(), migrationGuard{version: 1, schema: "public", tables: []string{"identity_outbox_bindings"}}},
	} {
		native, err := migrations.NewFSSource(ownedMigrationFiles{source.files}, ".")
		if err != nil {
			return nil, err
		}
		steps, err := native.Load(ctx)
		if err != nil {
			return nil, err
		}
		owned := migrationHistory{namespace: source.namespace, history: steps, owners: make(map[migrations.Version]ModuleID), guards: []migrationGuard{source.guard}}
		if source.owner == "audit/postgres" {
			owned.preflight = auditpg.FreshInstallPreflightSQL()
			owned.guards = append(owned.guards,
				migrationGuard{version: 2, schema: "audit", tables: []string{"records_accepted_order_idx", "retention_events_record_order_idx"}, columns: []string{"records.accepted_order", "retention_events.accepted_order"}},
				migrationGuard{version: 4, schema: "audit", tables: []string{"record_identities"}, functions: []string{"reject_record_identity_change", "canonical_json_string", "canonical_timestamp", "canonical_string_map", "canonical_actor", "canonical_record", "validate_record", "capture_record_identity"}},
				migrationGuard{version: 5, schema: "audit", tables: []string{"identity_command_bindings"}, functions: []string{"append_identity_record"}},
				migrationGuard{version: 6, schema: "audit", functions: []string{"identity_record_status"}},
				migrationGuard{version: 8, schema: "audit", tables: []string{"retention_policy"}},
				migrationGuard{version: 9, schema: "audit", tables: []string{"retention_policy_revisions"}},
				migrationGuard{version: 10, schema: "audit", tables: []string{"committed_query_snapshots"}, columns: []string{"records.accepted_xid"}, functions: []string{"save_committed_query_snapshot", "read_committed_query_snapshot"}},
				migrationGuard{version: 11, schema: "audit", tables: []string{"investigation_intents", "investigation_intents_expiration"}, functions: []string{"investigation_intent_record_valid", "commit_investigation_intent", "read_investigation_intent", "prune_expired_investigation_intents"}},
				migrationGuard{version: 12, schema: "audit", tables: []string{"audit_export_artifacts", "audit_export_artifact_chunks", "audit_export_artifacts_expiration"}, functions: []string{"stage_audit_export_artifact", "stage_audit_export_artifact_chunk", "audit_export_artifact_ready", "read_audit_export_artifact", "read_audit_export_artifact_chunk", "prune_expired_audit_export_artifacts"}},
				migrationGuard{version: 15, schema: "audit", tables: []string{"organization_deletion_acknowledgements"}, functions: []string{"keep_organization_deletion_acknowledgement"}},
				migrationGuard{version: 16, schema: "audit", tables: []string{"record_free_text"}, functions: []string{"guard_record_free_text", "append_record_free_text", "record_free_text_held", "erase_record_free_text", "require_record_free_text"}},
				migrationGuard{version: 17, schema: "audit", tables: []string{"user_anonymize_audit"}, functions: []string{"keep_user_anonymize_audit", "count_retained_admin_reasons"}})
		}
		for _, step := range steps {
			owned.owners[step.Version()] = source.owner
		}
		catalog = append(catalog, owned)
	}
	return catalog, nil
}

// Only immutable embedded files supplied by the selected upstream owners enter
// this adapter. No caller filesystem, path, SQL parser or runner is introduced.
// The native source retains filename/directive/checksum validation; these
// methods enforce its budgets before retaining content and preserve cancellation.
type ownedMigrationFiles struct{ files fs.FS }

func (f ownedMigrationFiles) ReadDir(ctx context.Context, root string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(f.files, root)
	if err != nil {
		return nil, err
	}
	if len(entries) > limits.MaxEntries {
		return nil, migrations.ErrSourceLimit
	}
	result := make([]migrations.SourceEntry, 0, len(entries))
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		if len(name) > limits.MaxNameBytes || len(name) > limits.MaxTotalNameBytes-total {
			return nil, migrations.ErrSourceLimit
		}
		total += len(name)
		result = append(result, migrations.SourceEntry{Name: name, Directory: entry.IsDir()})
	}
	return result, ctx.Err()
}

func (f ownedMigrationFiles) ReadFile(ctx context.Context, name string, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := f.files.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(limit) || info.Size() < 0 {
		return nil, migrations.ErrSourceLimit
	}
	wire, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > limit {
		return nil, migrations.ErrSourceLimit
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return wire, nil
}
