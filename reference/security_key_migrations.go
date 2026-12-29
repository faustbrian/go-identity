package reference

import (
	"cmp"
	"context"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyMFAMigrationNamespace is the stable ledger namespace of the
// security-key MFA factor history. Use the existing PostgreSQL migration
// backend's ForNamespace with this exact value.
const SecurityKeyMFAMigrationNamespace = "identity_mfa_security_key"

const (
	securityKeyWebAuthnNamespace = "webauthn_mfa_security_key"
	securityKeyWebAuthnVersion   = migrations.Version(7)
	securityKeyEnrollmentVersion = migrations.Version(50)
	securityKeyIndexVersion      = migrations.Version(51)
	securityKeyFactorVersion     = migrations.Version(52)
	// securityKeyActivationRequestVersion retains the verify request digest.
	securityKeyActivationRequestVersion = migrations.Version(53)
	// identityMFAImmutablePrefix is the identity_mfa prefix the OTP factor
	// history (identity_mfa_otp) is built on.
	identityMFAImmutablePrefix   = 6
	securityKeyPasswordNamespace = "identity_security_key_password"
	// securityKeyPasswordVersion follows every password version the graph
	// allocates (administrative password set is 10000).
	securityKeyPasswordVersion = migrations.Version(10100)
)

// webauthnProtocolHistory is the one WebAuthn protocol history that passkeys
// and security keys share.
func webauthnProtocolHistory(ctx context.Context) (migrationHistory, error) {
	protocol, err := (webauthnpg.MigrationSource{}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	h := migrationHistory{namespace: "webauthn", history: protocol, owners: make(map[migrations.Version]ModuleID, len(protocol)), guards: []migrationGuard{
		{version: 1, schema: "webauthn"},
		{version: 2, schema: "webauthn", constraints: []string{"effects.effects_subject_namespace"}, constraintValue: "webauthn.begin-get-discoverable"},
		{version: 3, schema: "webauthn", constraints: []string{"effects.effects_subject_namespace"}, constraintValue: "identity.passkey.signin-options"},
		{version: 5, schema: "webauthn", columns: []string{"ceremonies.authorization_expires_at", "ceremonies.authorization_ceremony_id", "effects.enrollment_stage", "effects.enrollment_source"}, constraints: []string{"ceremonies.ceremonies_enrollment_authority", "effects.effects_enrollment_profile"}},
		{version: 6, schema: "webauthn", columns: []string{"effects.removal_before_credential", "effects.removal_after_credential"}, constraints: []string{"effects.effects_removal_assertion_profile"}},
		{version: 7, schema: "webauthn", columns: []string{"ceremonies.step_up_scope_digest"}, constraints: []string{"ceremonies.ceremonies_step_up_scope"}},
	}}
	for _, step := range protocol {
		h.owners[step.Version()] = "webauthn/postgres"
	}
	return h, nil
}

// securityKeyMFAHistory builds the native-only factor history on the
// factor-references ledger: identity_mfa's immutable prefix, which
// identity_mfa_otp was built on, then identity_mfa_otp, which holds
// factor_references. identity_mfa's later steps (trusted-device revoke,
// organization actions and the like) live in their own physical ledger and
// overlap identity_mfa_otp's version numbers, so they are no part of this
// base. The base only validates the native sources; the history keeps just
// the security-key suffix, whose steps and checksums do not depend on it.
func securityKeyMFAHistory(ctx context.Context, catalog []migrationHistory, stepUp, removal, disable bool) (migrationHistory, error) {
	invalid := identity.InvalidInputError{Field: "reference_security_key_migrations"}
	var prefix, references []migrations.Migration
	for _, h := range catalog {
		switch h.namespace {
		case "identity_mfa":
			prefix = h.history
		case "identity_mfa_otp":
			references = h.history
		case SecurityKeyMFAMigrationNamespace:
			return migrationHistory{}, invalid
		}
	}
	if len(prefix) < identityMFAImmutablePrefix || len(references) == 0 {
		return migrationHistory{}, invalid
	}
	base := append(slices.Clone(prefix[:identityMFAImmutablePrefix]), references...)
	var source migrations.Source = mfapg.SecurityKeyEnrollmentMigrationSource{Base: fixedMigrationSource(base), Version: securityKeyEnrollmentVersion}
	source = mfapg.SecurityKeyFactorMigrationSource{Base: source, IndexVersion: securityKeyIndexVersion, Version: securityKeyFactorVersion}
	source = mfapg.SecurityKeyActivationRequestMigrationSource{Base: source, Version: securityKeyActivationRequestVersion}
	if removal && !stepUp || disable && !removal {
		return migrationHistory{}, invalid
	}
	if stepUp {
		// Step-up proof storage follows the confirmed factors.
		source = mfapg.SecurityKeyStepUpMigrationSource{Base: source, Version: securityKeyStepUpVersion}
	}
	if removal {
		// Removal binds step-up proofs to a target factor, validates those
		// CHECKs in a separate step, then adds its effect table.
		source = mfapg.SecurityKeyStepUpTargetMigrationSource{Base: source, Version: securityKeyStepUpTargetVersion, ValidationVersion: securityKeyStepUpTargetValidateVersion}
		source = mfapg.SecurityKeyFactorUpdateMigrationSource{Base: source, Version: securityKeyRemovalVersion}
	}
	if disable {
		// Disable widens the proof and effect CHECKs under new names NOT
		// VALID, validates them, then cuts over to the canonical names.
		source = mfapg.SecurityKeyDisableMigrationSource{Base: source, Version: securityKeyDisableVersion, ValidationVersion: securityKeyDisableValidateVersion, CutoverVersion: securityKeyDisableCutoverVersion}
	}
	full, err := source.Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	const owner ModuleID = "identity/mfa/postgres"
	// The subject index is built CONCURRENTLY and the factor step attaches it,
	// so the native runner installs the whole suffix outside Reference.
	h := migrationHistory{
		namespace: SecurityKeyMFAMigrationNamespace, history: slices.Clone(full[len(base):]),
		owners:     map[migrations.Version]ModuleID{securityKeyEnrollmentVersion: owner, securityKeyIndexVersion: owner, securityKeyFactorVersion: owner, securityKeyActivationRequestVersion: owner},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{
			{version: securityKeyEnrollmentVersion, schema: "identity_mfa", tables: []string{"security_key_enrollments"}},
			{version: securityKeyFactorVersion, schema: "identity_mfa", tables: []string{"security_key_factors"}, constraints: []string{"security_key_enrollments.mfa_security_key_enrollment_subject"}},
			{version: securityKeyActivationRequestVersion, schema: "identity_mfa", columns: []string{"security_key_factors.activation_request_digest"}},
		},
	}
	if stepUp {
		h.owners[securityKeyStepUpVersion] = owner
		h.guards = append(h.guards, migrationGuard{version: securityKeyStepUpVersion, schema: "identity_mfa", tables: []string{"security_key_factor_verifications"}})
	}
	if removal {
		// Validation adds no object; readiness checks convalidated itself.
		h.owners[securityKeyStepUpTargetVersion], h.owners[securityKeyStepUpTargetValidateVersion], h.owners[securityKeyRemovalVersion] = owner, owner, owner
		h.guards = append(h.guards,
			migrationGuard{version: securityKeyStepUpTargetVersion, schema: "identity_mfa", columns: []string{"security_key_factor_verifications.target_factor_id"}, constraints: []string{"security_key_factor_verifications.security_key_factor_verifications_one_record", "security_key_factor_verifications.security_key_factor_verifications_target_use", "security_key_factor_verifications.security_key_factor_verifications_target_format"}},
			migrationGuard{version: securityKeyRemovalVersion, schema: "identity_mfa", tables: []string{"security_key_factor_update_effects"}})
	}
	if disable {
		// The expand step's replacement names do not outlive the cutover,
		// and the cutover adds no object; readiness checks the canonical
		// definitions itself.
		h.owners[securityKeyDisableVersion], h.owners[securityKeyDisableValidateVersion], h.owners[securityKeyDisableCutoverVersion] = owner, owner, owner
		h.guards = append(h.guards,
			migrationGuard{version: securityKeyDisableVersion, schema: "identity_mfa", columns: []string{"security_key_factor_update_effects.disable_target"}, constraints: []string{"security_key_factor_update_effects.security_key_factor_update_effects_disable_target"}})
	}
	return h, nil
}

// securityKeyMigrationCatalog installs the selected security-key storage:
// the shared MFA prefix and factor references, the WebAuthn protocol history
// and its security-key effect extension, then the native-only factor history.
func (s StoreSet) securityKeyMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state == nil || s.state.features == nil || !s.state.features.securityKeys {
		return catalog, nil
	}
	present := func(namespace string) int {
		return slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
	}
	var err error
	if i := present("identity_mfa"); i < 0 || len(catalog[i].history) < 6 {
		catalog, err = mfaEnrollmentMigrationCatalog(ctx, catalog, s.state.config.Schema)
		if err != nil {
			return nil, err
		}
	}
	if present("identity_mfa_otp") < 0 {
		// Factor references occupy their own physical ledger. Build them on
		// identity_mfa's immutable prefix, as administrative reset does, not
		// on its later steps, whose versions overlap this ledger; the
		// installed steps are the same either way.
		// Installs OTP factor storage: keep StoreConfiguration.installsOTPFactorStorage in step.
		prefix := migrationHistory{namespace: "identity_mfa", history: catalog[present("identity_mfa")].history[:identityMFAImmutablePrefix]}
		references, err := mfaOTPFactorHistory(ctx, []migrationHistory{prefix}, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, references)
	}
	if present("webauthn") < 0 {
		protocol, err := webauthnProtocolHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, protocol)
	}
	effects, err := (webauthnpg.SecurityKeyMigrationSource{Version: securityKeyWebAuthnVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{namespace: securityKeyWebAuthnNamespace, history: effects,
		owners: map[migrations.Version]ModuleID{securityKeyWebAuthnVersion: "webauthn/postgres"},
		guards: []migrationGuard{{version: securityKeyWebAuthnVersion, schema: "webauthn", constraints: []string{"effects.effects_subject_namespace"}, constraintValue: "identity.mfa.security-key-assert-verify"}}})
	// Selected step-up, or a retained history after deselection, keeps the
	// proof storage the database installed.
	factors, err := securityKeyMFAHistory(ctx, catalog, s.state.features.retainSecurityKeyStepUpHistory, s.state.features.retainSecurityKeyRemovalHistory, s.state.features.retainSecurityKeyDisableHistory)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, factors)
	// The removal revokes sessions through the factor-update session effect,
	// whose disposition history TOTP or OTP management may already select.
	if s.state.features.retainSecurityKeyRemovalHistory {
		if catalog, err = s.securityKeyRemovalSessionHistory(ctx, catalog); err != nil {
			return nil, err
		}
	}
	// Disable revokes sessions through the disable session effect, whose
	// disposition purpose (version 3, or TOTP replacement's version 4)
	// TOTP or OTP disable may already select.
	if s.state.features.retainSecurityKeyDisableHistory {
		index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_mfa_recovery_dispositions" })
		if index < 0 {
			return nil, identity.InvalidInputError{Field: "reference_security_key_disable_session_history"}
		}
		if catalog, err = appendOTPDisableSessionHistory(ctx, catalog, index, s.state.features.migrations.passwordSigninSchema, true); err != nil {
			return nil, err
		}
	}
	// Selected enrollment, or a retained history after deselection, keeps
	// the security-key password purpose the database installed.
	if !s.state.features.retainSecurityKeyEnrollmentHistory {
		return catalog, nil
	}
	return securityKeyPasswordHistory(ctx, catalog)
}

// securityKeyPasswordHistory appends the security-key enrollment purpose to
// the password one-use tuple after every selected password suffix. Native
// validation authenticates each installed predecessor; a password history it
// does not know is refused rather than composed.
func securityKeyPasswordHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	const owner ModuleID = "identity/password/postgres"
	var passwords []migrations.Migration
	for _, h := range catalog {
		if h.namespace == securityKeyPasswordNamespace {
			return nil, identity.InvalidInputError{Field: "reference_security_key_password_history"}
		}
		for _, step := range h.history {
			if h.owners[step.Version()] == owner {
				passwords = append(passwords, step)
			}
		}
	}
	slices.SortFunc(passwords, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	if len(passwords) == 0 || passwords[len(passwords)-1].Version() >= securityKeyPasswordVersion {
		return nil, identity.InvalidInputError{Field: "reference_security_key_password_history"}
	}
	steps, err := (passwordpg.SecurityKeyReauthenticationMigrationSource{Base: fixedMigrationSource(passwords), AddVersion: securityKeyPasswordVersion, ValidateVersion: securityKeyPasswordVersion + 1, CutoverVersion: securityKeyPasswordVersion + 2}).Load(ctx)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_password_history"}
	}
	// The native source returns the base unchanged followed by exactly the
	// three allocated steps; any other shape is refused, not composed.
	if len(steps) != len(passwords)+3 {
		return nil, identity.InvalidInputError{Field: "reference_security_key_password_history"}
	}
	for i, step := range passwords {
		if steps[i].Version() != step.Version() {
			return nil, identity.InvalidInputError{Field: "reference_security_key_password_history"}
		}
	}
	steps = steps[len(passwords):]
	for i, step := range steps {
		if step.Version() != securityKeyPasswordVersion+migrations.Version(i) {
			return nil, identity.InvalidInputError{Field: "reference_security_key_password_history"}
		}
	}
	h := migrationHistory{namespace: securityKeyPasswordNamespace, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)),
		guards: []migrationGuard{{version: securityKeyPasswordVersion + 2, schema: "identity_password", constraints: []string{"reauthentication_records.reauthentication_consumption_complete"}, constraintValue: "identity.mfa.security-key-register-options"}}}
	for _, step := range steps {
		h.owners[step.Version()] = owner
	}
	return append(catalog, h), nil
}

// SecurityKeyMFAMigrations exposes the selected security-key factor history
// for the SecurityKeyMFAMigrationNamespace ledger. Apply the Reference
// transactional histories first, then this source through the native
// nontransactional runner, before Initialize: its subject index is built
// CONCURRENTLY. It does not execute or adopt existing objects.
func (s StoreSet) SecurityKeyMFAMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_security_key_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	f := s.state.features
	selected := !s.state.closed && f != nil && f.composed && f.securityKeys
	s.state.mu.Unlock()
	if !selected {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == SecurityKeyMFAMigrationNamespace })
	if i < 0 {
		return nil, identity.UnavailableError{}
	}
	return fixedMigrationSource(slices.Clone(catalog[i].history)), nil
}

// securityKeySessionMigrationCatalog installs the security-key session record
// history (schemas 23 and 24) after every session record predecessor, when
// security-key completion is selected or its history is already installed.
// The native source validates the actual predecessor and refuses unknown ones.
func (s StoreSet) securityKeySessionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state == nil || s.state.features == nil {
		return catalog, nil
	}
	schema := s.state.features.migrations.passwordSigninSchema
	if schema == "" {
		return catalog, nil
	}
	if s.state.features.securityKeyCompletion == nil {
		installed, err := s.securityKeySessionMigrationInstalled(ctx, schema)
		if err != nil || !installed {
			return catalog, err
		}
	}
	previous := ""
	for _, history := range catalog {
		for _, guard := range history.guards {
			if guard.schema != schema {
				continue
			}
			for _, constraint := range guard.constraints {
				if strings.HasPrefix(constraint, "sessions.session_record_binding_") {
					previous = strings.TrimPrefix(constraint, "sessions.")
				}
			}
		}
	}
	record, err := (sessionpg.SecurityKeyMFARecordMigrationSource{Schema: schema, PreviousConstraint: previous, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres", 3: "identity/session/postgres"}
	return append(catalog, migrationHistory{namespace: securityKeySessionNamespace, history: record, owners: owners,
		guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_security_key_mfa_v1", "sessions.session_credential_continuation_security_key_mfa_v1"}}}}), nil
}

const securityKeySessionNamespace = "identity_session_security_key_mfa_record"

// securityKeySessionMigrationInstalled keeps an installed history in the
// catalog after completion is deselected; it selects no operation owner.
func (s StoreSet) securityKeySessionMigrationInstalled(ctx context.Context, schema string) (bool, error) {
	if s.state.pool == nil || s.state.pool.Raw() == nil {
		return false, nil
	}
	var installed bool
	err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1)
 OR EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$2 AND c.relname='sessions' AND k.conname='session_record_binding_security_key_mfa_v1')`,
		"golib_migrations_"+securityKeySessionNamespace, schema).Scan(&installed)
	return installed, err
}

// securityKeyRemovalSessionHistory selects the session disposition history
// with its factor-update extension (versions 1 and 2), reusing the one TOTP
// or OTP management already selected and adding only what it lacks.
func (s StoreSet) securityKeyRemovalSessionHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	schema := s.state.features.migrations.passwordSigninSchema
	if schema == "" {
		return nil, identity.InvalidInputError{Field: "reference_security_key_removal_session_history"}
	}
	extension, err := (sessionpg.MFAFactorUpdateSessionMigrationSource{Schema: schema, Version: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for j, existing := range catalog {
		if existing.namespace != "identity_mfa_recovery_dispositions" {
			continue
		}
		if existing.owners[2] == "" {
			catalog[j].history = append(append(existing.history[:0:0], existing.history...), extension...)
			catalog[j].owners = make(map[migrations.Version]ModuleID, len(existing.owners)+1)
			for v, owner := range existing.owners {
				catalog[j].owners[v] = owner
			}
			catalog[j].owners[2] = "identity/session/postgres"
		}
		return catalog, nil
	}
	dispositions, err := (sessionpg.MFARecoverySessionMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_mfa_recovery_dispositions", history: append(dispositions, extension...),
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres", 2: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"mfa_recovery_dispositions"}}}}), nil
}
