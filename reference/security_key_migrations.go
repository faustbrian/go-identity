package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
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
	full, err := source.Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	const owner ModuleID = "identity/mfa/postgres"
	// The subject index is built CONCURRENTLY and the factor step attaches it,
	// so the native runner installs the whole suffix outside Reference.
	return migrationHistory{
		namespace: SecurityKeyMFAMigrationNamespace, history: slices.Clone(full[len(base):]),
		owners:     map[migrations.Version]ModuleID{securityKeyEnrollmentVersion: owner, securityKeyIndexVersion: owner, securityKeyFactorVersion: owner},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{
			{version: securityKeyEnrollmentVersion, schema: "identity_mfa", tables: []string{"security_key_enrollments"}},
			{version: securityKeyFactorVersion, schema: "identity_mfa", tables: []string{"security_key_factors"}, constraints: []string{"security_key_enrollments.mfa_security_key_enrollment_subject"}},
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
	return append(catalog, factors), nil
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
