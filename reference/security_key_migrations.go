package reference

import (
	"cmp"
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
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
	securityKeyPasswordNamespace        = "identity_security_key_password"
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
	}}
	for _, step := range protocol {
		h.owners[step.Version()] = "webauthn/postgres"
	}
	return h, nil
}

// securityKeyMFAHistory builds the native-only factor history on the selected
// identity_mfa and identity_mfa_otp histories, which hold factor_references.
func securityKeyMFAHistory(ctx context.Context, catalog []migrationHistory) (migrationHistory, error) {
	invalid := identity.InvalidInputError{Field: "reference_security_key_migrations"}
	var base, references []migrations.Migration
	for _, h := range catalog {
		switch h.namespace {
		case "identity_mfa":
			base = h.history
		case "identity_mfa_otp":
			references = h.history
		case SecurityKeyMFAMigrationNamespace:
			return migrationHistory{}, invalid
		}
	}
	if len(base) == 0 || len(references) == 0 {
		return migrationHistory{}, invalid
	}
	base = append(slices.Clone(base), references...)
	var source migrations.Source = mfapg.SecurityKeyEnrollmentMigrationSource{Base: fixedMigrationSource(base), Version: securityKeyEnrollmentVersion}
	source = mfapg.SecurityKeyFactorMigrationSource{Base: source, IndexVersion: securityKeyIndexVersion, Version: securityKeyFactorVersion}
	source = mfapg.SecurityKeyActivationRequestMigrationSource{Base: source, Version: securityKeyActivationRequestVersion}
	full, err := source.Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	const owner ModuleID = "identity/mfa/postgres"
	// The subject index is built CONCURRENTLY and the factor step attaches it,
	// so the native runner installs the whole suffix outside Reference.
	return migrationHistory{
		namespace: SecurityKeyMFAMigrationNamespace, history: slices.Clone(full[len(base):]),
		owners:     map[migrations.Version]ModuleID{securityKeyEnrollmentVersion: owner, securityKeyIndexVersion: owner, securityKeyFactorVersion: owner, securityKeyActivationRequestVersion: owner},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{
			{version: securityKeyEnrollmentVersion, schema: "identity_mfa", tables: []string{"security_key_enrollments"}},
			{version: securityKeyFactorVersion, schema: "identity_mfa", tables: []string{"security_key_factors"}, constraints: []string{"security_key_enrollments.mfa_security_key_enrollment_subject"}},
			{version: securityKeyActivationRequestVersion, schema: "identity_mfa", columns: []string{"security_key_factors.activation_request_digest"}},
		},
	}, nil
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
		// Installs OTP factor storage: keep StoreConfiguration.installsOTPFactorStorage in step.
		references, err := mfaOTPFactorHistory(ctx, catalog, false)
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
	factors, err := securityKeyMFAHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, factors)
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
