package reference

import (
	"context"
	oauth "github.com/faustbrian/go-oauth-server"
	"slices"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

const workloadExchangeVersion = 3

// oauthAccessSigningVersion is the signing lifecycle step of JWT access in
// its own namespace, so its version, predecessor and checksum never depend on
// which other optional protocol steps are selected.
const oauthAccessSigningVersion = 100

const oauthAccessSigningNamespace = "identity_oauth_access_signing"

func oauthAccessSigningGuard(schema string) migrationGuard {
	return migrationGuard{version: oauthAccessSigningVersion, schema: schema, tables: []string{"signing_keys", "signing_selection"}}
}

// oauthAccessSigningHistory is the one-step signing lifecycle history of a
// JWT access issuer. The SQL is the owner's fixed schema; the step is loaded
// beneath an unrelated fixed base only to satisfy the owner's ordering rule.
func oauthAccessSigningHistory(ctx context.Context, schema string) (migrationHistory, error) {
	return oauthAccessSigningHistoryIn(ctx, oauthAccessSigningNamespace, schema)
}

// oauthAccessSigningHistoryIn is oauthAccessSigningHistory under an issuer's
// own namespace, so issuers with separate schemas never share a history.
func oauthAccessSigningHistoryIn(ctx context.Context, namespace, schema string) (migrationHistory, error) {
	steps, err := (oauthpg.SigningMigrationSource{Base: oauthpg.MigrationSource{Schema: schema, Version: 1}, Schema: schema, Version: oauthAccessSigningVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	step := steps[len(steps)-1:]
	return migrationHistory{namespace: namespace, history: step, owners: map[migrations.Version]ModuleID{oauthAccessSigningVersion: "oauth-server/postgres"}, guards: []migrationGuard{oauthAccessSigningGuard(schema)}}, nil
}

func (s StoreSet) requireOAuthAccessSigningMigration(ctx context.Context, schema string) error {
	const owner ModuleID = "oauth-server/postgres"
	status, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{owner}})
	if err != nil || len(status.Statuses) != 1 || status.Statuses[0].CurrentVersion < oauthAccessSigningVersion || status.Statuses[0].Compatibility != MigrationCompatible {
		// Shared by every JWT access issuer: the caller's cause, else unavailable.
		if err := identity.CallerCause(ctx); err != nil {
			return err
		}
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, []migrationHistory{{
		owners: map[migrations.Version]ModuleID{oauthAccessSigningVersion: "oauth-server/postgres"}, guards: []migrationGuard{oauthAccessSigningGuard(schema)},
	}})
	if err != nil {
		return identity.UnavailableError{}
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

func oauthWorkloadExchangeGuard(schema string) migrationGuard {
	return migrationGuard{version: workloadExchangeVersion, schema: schema,
		columns:     []string{"artifacts.workload_exchange", "artifacts.metadata_version"},
		constraints: []string{"artifacts.artifacts_workload_exchange_shape"}}
}

func (s StoreSet) requireOAuthWorkloadExchangeMigration(ctx context.Context, schema string) error {
	const owner ModuleID = "oauth-server/postgres"
	// The owner's current version is its highest step across namespaces; the
	// access signing step sits above the exchange step, and the guard below
	// proves the exchange schema itself.
	status, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{owner}})
	if err != nil || len(status.Statuses) != 1 || status.Statuses[0].CurrentVersion < workloadExchangeVersion || status.Statuses[0].Compatibility != MigrationCompatible {
		return oauthWorkloadFailure(ctx)
	}
	present, err := readinessSchemaPresent(ctx, s.state, []migrationHistory{{
		owners: map[migrations.Version]ModuleID{workloadExchangeVersion: owner}, guards: []migrationGuard{oauthWorkloadExchangeGuard(schema)},
	}})
	if err != nil {
		return oauthWorkloadFailure(ctx)
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

// Retain the existing shared kernel/risk prefix byte for byte. This separate
// workload lineage installs only owner-supplied forward suffixes; it does not
// insert older steps beneath a previously installed human-session history.
func (s StoreSet) oauthWorkloadMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.oauthWorkload
	base := fixedMigrationSource(catalog[0].history)
	prepared := kernel.PreparationMigrationSource{Base: base, Version: 1012}
	admission := kernel.AdmissionPreparationMigrationSource{Base: prepared, Version: 1013}
	status := kernel.StatusMigrationSource{Base: admission, Version: 1014}
	credentials := kernel.CredentialMigrationSource{Base: status, Version: 1015}
	directory := kernel.DirectoryAuthorityMigrationSource{Base: credentials, Version: 1016, GlobalAuthorityID: n.global, TenantIDs: n.tenants}
	keyed := kernel.RequestKeyMigrationSource{Base: directory, Version: 1017}
	full, err := (kernel.RequestKeyPreparationMigrationSource{Base: keyed, Version: 1018}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owned := migrationHistory{namespace: "identity_oauth_kernel", history: full[len(catalog[0].history):], owners: make(map[migrations.Version]ModuleID)}
	for _, step := range owned.history {
		owned.owners[step.Version()] = "identity/postgres"
	}
	for _, guard := range sharedSuffixGuards(s.state.config.Schema) {
		if _, selected := owned.owners[guard.version]; selected {
			owned.guards = append(owned.guards, guard)
		}
	}
	catalog = append(catalog, owned)
	catalog, err = counterPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	riskBase := riskpg.MigrationSource{Schema: s.state.config.Schema, Version: 1000}
	issued := riskpg.IssuanceIDMigrationSource{Base: riskBase, Version: 1001}
	reserved := riskpg.ReservationMigrationSource{Base: issued, Version: 1002}
	counters := riskpg.CounterMigrationSource{Base: reserved, Version: 1003}
	lockouts, err := (riskpg.LockoutMigrationSource{Base: counters, Version: 2000}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_oauth_risk", history: lockouts[len(lockouts)-1:], owners: map[migrations.Version]ModuleID{2000: "identity/risk/postgres"}, guards: []migrationGuard{{version: 2000, schema: s.state.config.Schema, tables: []string{"counter_lockouts", "risk_lockout_expiry"}}}})
	auth, err := authority.AuthoritySchemaMigration(1300)
	if err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(migrations.Version(auth.Version), auth.Name, migrations.TransactionModeDefault, auth.Up, auth.Down)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_oauth_authorization", history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{step.Version(): "authorization/postgres"}, guards: []migrationGuard{{version: step.Version(), schema: "public", tables: []string{"authorization_subject_authorities"}}}})
	var protocolSource migrations.Source = oauthpg.WorkloadMigrationSource{Base: oauthpg.MigrationSource{Schema: n.schema, Version: 1}, Schema: n.schema, Version: 2}
	if len(n.exchangeClients) != 0 {
		protocolSource = oauthpg.WorkloadExchangeMigrationSource{Base: protocolSource, Schema: n.schema, Version: workloadExchangeVersion}
	}
	protocol, err := protocolSource.Load(ctx)
	if err != nil {
		return nil, err
	}
	protocolHistory := migrationHistory{namespace: "identity_oauth", history: protocol, owners: map[migrations.Version]ModuleID{1: "oauth-server/postgres", 2: "oauth-server/postgres"}, guards: []migrationGuard{
		{version: 1, schema: n.schema},
		{version: 1, schema: n.schema, tables: []string{"grants", "artifacts", "effects"}},
		{version: 2, schema: n.schema, columns: []string{"grants.workload_source", "grants.workload_only", "artifacts.workload_only"}, constraints: []string{"grants.grants_typed_subject", "grants.grants_typed_reference", "artifacts.artifacts_typed_parent", "artifacts.artifacts_workload_access_only", "artifacts.artifacts_typed_root"}},
	}}
	if len(n.exchangeClients) != 0 {
		protocolHistory.owners[workloadExchangeVersion] = "oauth-server/postgres"
		protocolHistory.guards = append(protocolHistory.guards, oauthWorkloadExchangeGuard(n.schema))
	}
	catalog = append(catalog, protocolHistory)
	if n.accessSigning != nil {
		signing, err := oauthAccessSigningHistory(ctx, n.schema)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, signing)
	}
	return infrastructureMigrationCatalog(ctx, catalog)
}

// keyedAccessSubject is the bound subject source of an issuer without an OIDC
// child: Keyed with its dedicated key, or none, so a store that must emit a
// subject without one fails closed at construction. A key that reuses the
// intent key or any token digest key is not dedicated: it yields an invalid
// source, which the store refuses at construction.
func keyedAccessSubject(key, intent [32]byte, tokenKeys []oauth.TokenDigestKey) oauthpg.AccessSubjectSource {
	if key == ([32]byte{}) {
		return 0
	}
	if key == intent || slices.ContainsFunc(tokenKeys, func(existing oauth.TokenDigestKey) bool { return sameTokenDigestKey(key, existing) }) {
		return oauthpg.AccessSubjectKeyed + 1
	}
	return oauthpg.AccessSubjectKeyed
}

// sameTokenDigestKey reports whether material is the token digest key's own
// material, by comparing both keys' digests of one fixed probe token. The
// key's material is never exposed.
func sameTokenDigestKey(material [32]byte, key oauth.TokenDigestKey) bool {
	candidate, err := oauth.NewTokenDigestKey(key.Version(), material[:])
	if err != nil {
		return false
	}
	probe, err := oauth.ParseToken("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA")
	if err != nil {
		return false
	}
	issuer, err := oauth.NewIssuer("https://subject-key.invalid")
	if err != nil {
		return false
	}
	scope := oauth.TokenScope{Issuer: issuer, Environment: "probe", ClientID: "probe", Kind: oauth.TokenAccess}
	a, errA := probe.Digest(candidate, scope)
	b, errB := probe.Digest(key, scope)
	return errA == nil && errB == nil && a == b
}
