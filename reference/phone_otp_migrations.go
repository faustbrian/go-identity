package reference

import (
	"context"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Phone OTP is the final selected provenance suffix. Reuse owner migrations,
// including the installed session predecessor, without changing prior SQL or
// selecting any password workflow merely to admit the new issuance purpose.
func (s StoreSet) phoneOTPSigninMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.phoneOTPSignin == nil {
		return catalog, nil
	}
	present := func(namespace string) bool {
		return slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
	}
	if !present("identity_username_kernel") {
		var history []migrations.Migration
		for _, h := range catalog {
			for _, step := range h.history {
				if h.owners[step.Version()] == "identity/postgres" {
					history = append(history, step)
				}
			}
		}
		steps, err := (kernel.IdentifierNormalizationMigrationSource{Base: fixedMigrationSource(history), Version: 1800}).Load(ctx)
		if err != nil {
			return nil, err
		}
		step := steps[len(steps)-1]
		catalog = append(catalog, migrationHistory{namespace: "identity_username_kernel", history: []migrations.Migration{step}, owners: map[migrations.Version]ModuleID{1800: "identity/postgres"}, guards: []migrationGuard{{version: 1800, schema: "identity", columns: []string{"identifiers.normalization_profile", "identifiers.normalization_version"}}}})
	}
	schema := s.state.features.phoneOTPSessionSchema()
	if s.state.features.phoneOTPSignin.totp != nil {
		// Install the shared MFA factor, continuation, capability, counter and
		// session-record predecessors before the purpose suffix names them.
		var err error
		catalog, err = phoneOTPTOTPPrerequisiteCatalog(ctx, catalog, schema, s.state.config.Schema, s.state.features.verificationSessionLineage == VerificationBeforeMFA)
		if err != nil {
			return nil, err
		}
	}
	if !present("identity_password_session") {
		steps, err := (sessionpg.PasswordSigninMigrationSource{Schema: schema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_password_session", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"}, guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"session_issuances.session_issuances_purpose_v3"}}}})
	}
	predecessor := sessionpg.UsernameSigninAfterPassword
	switch {
	case present("identity_verification_mfa_session"):
		predecessor = sessionpg.UsernameSigninAfterVerificationMFA
	case present("identity_verification_signin_session"):
		predecessor = sessionpg.UsernameSigninAfterVerification
	case present("identity_magiclink_mfa_session"):
		predecessor = sessionpg.UsernameSigninAfterMFA
	case present("identity_magiclink_session"):
		predecessor = sessionpg.UsernameSigninAfterMagicLink
	case present("identity_registration_session"):
		predecessor = sessionpg.UsernameSigninAfterSignup
	}
	steps, err := (sessionpg.PhoneOTPSigninMigrationSource{Schema: schema, Version: 1, Predecessor: predecessor, MFASignin: predecessor == sessionpg.UsernameSigninAfterVerification && present("identity_magiclink_mfa_session"), UsernameSignin: present("identity_username_password"), PhonePasswordSignin: present("identity_phone_signin_session")}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_phone_otp_signin_session", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"}, guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"session_issuances.session_issuances_purpose_phone_otp_v1"}}}}), nil
}

func (f *featureState) phoneOTPSessionSchema() string {
	if f.migrations.signinSchema != "" {
		return f.migrations.signinSchema
	}
	return f.migrations.passwordSigninSchema
}

// The phone SMS-code MFA profile shares the native factor, continuation and
// MFA session histories of the other TOTP origins. Reuse their permanent
// allocations without selecting magic-link or password login.
func phoneOTPTOTPPrerequisiteCatalog(ctx context.Context, catalog []migrationHistory, schema, riskSchema string, verificationFirst bool) ([]migrationHistory, error) {
	factors := slices.ContainsFunc(catalog, func(h migrationHistory) bool {
		return h.namespace == "identity_mfa" && slices.ContainsFunc(h.history, func(m migrations.Migration) bool { return m.Name() == "identity_mfa_totp_factors" })
	})
	var err error
	if !factors {
		// Another selected MFA owner may already have extended this history
		// past the enrollment prefix; never replace or rewrite it.
		catalog, err = mfaEnrollmentMigrationCatalog(ctx, catalog, riskSchema)
		if err != nil {
			return nil, err
		}
	}
	present := func(namespace string) bool {
		return slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
	}
	if !present("identity_magiclink_session") {
		catalog, err = magicLinkMigrationCatalog(ctx, catalog, schema)
		if err != nil {
			return nil, err
		}
	}
	if !present("identity_magiclink_mfa_session") {
		catalog, err = magicLinkTOTPRequiredMigrations(ctx, catalog, schema, riskSchema, verificationFirst)
		if err != nil {
			return nil, err
		}
	}
	return catalog, nil
}

// PhoneOTPMFAIndexMigrationNamespace owns the confirmed-TOTP partial index
// that phone SMS-code MFA signin reads. Its CREATE INDEX CONCURRENTLY step
// runs only through the native runner (PhoneOTPMFAIndexMigrationSource).
const PhoneOTPMFAIndexMigrationNamespace = "identity_phone_otp_mfa_index"

const (
	phoneOTPMFAContinuationVersion = 300
	phoneOTPMFAIndexVersion        = 302
)

// phoneOTPTOTPMigrationCatalog is the final continuation-origin and session
// record suffix. It follows every selected passkey, trusted-device and other
// record or origin replacement, naming whichever constraint is installed.
// Unordered continuation histories fail closed rather than guessing.
func (s StoreSet) phoneOTPTOTPMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.phoneOTPSignin == nil || f.phoneOTPSignin.totp == nil {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_phone_otp_totp_migrations"}
	schema := f.phoneOTPSessionSchema()
	var factors, origins []migrations.Migration
	previous := ""
	for _, h := range catalog {
		switch h.namespace {
		case "identity_mfa":
			factors = h.history
		case "identity_verification_mfa", "identity_username_mfa_continuation", "identity_phone_mfa_continuation", "identity_passkey_mfa":
			for _, step := range h.history {
				// These ledgers hold only origin replacements; anything else is
				// an unknown history this suffix cannot reason about.
				if !phoneOTPOriginSteps[step.Name()] {
					return nil, invalid
				}
				origins = append(origins, step)
			}
		}
		for _, guard := range h.guards {
			if guard.schema != schema {
				continue
			}
			for _, name := range guard.constraints {
				if strings.HasPrefix(name, "sessions.session_record_binding_") {
					previous = strings.TrimPrefix(name, "sessions.")
				}
			}
		}
	}
	if len(factors) == 0 || previous == "" {
		return nil, invalid
	}
	base, err := phoneOTPContinuationOriginBase(factors, origins)
	if err != nil {
		return nil, err
	}
	continuation, err := (mfapg.PhoneOTPContinuationMigrationSource{Base: fixedMigrationSource(base), Version: phoneOTPMFAContinuationVersion, ValidationVersion: phoneOTPMFAContinuationVersion + 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index, err := s.PhoneOTPMFAIndexMigrationSource()
	if err != nil {
		return nil, err
	}
	indexSteps, err := index.Load(ctx)
	if err != nil {
		return nil, err
	}
	records, err := (sessionpg.PhoneOTPMFARecordMigrationSource{Schema: schema, PreviousConstraint: previous, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owners := func(owner ModuleID, steps []migrations.Migration) map[migrations.Version]ModuleID {
		out := make(map[migrations.Version]ModuleID, len(steps))
		for _, step := range steps {
			out[step.Version()] = owner
		}
		return out
	}
	origin := continuation[len(continuation)-2:]
	return append(catalog,
		migrationHistory{namespace: "identity_phone_otp_mfa_continuation", history: origin, owners: owners("identity/mfa/postgres", origin), guards: []migrationGuard{{version: phoneOTPMFAContinuationVersion, schema: "identity_mfa", constraints: []string{"continuations.continuations_origin_purpose_phone_otp_v1"}}}},
		migrationHistory{namespace: PhoneOTPMFAIndexMigrationNamespace, history: indexSteps, owners: owners("identity/mfa/postgres", indexSteps), nativeOnly: true, nativeAfterReference: true, guards: []migrationGuard{{version: phoneOTPMFAIndexVersion, schema: "identity_mfa", tables: []string{"mfa_confirmed_totp_by_user"}}}},
		migrationHistory{namespace: "identity_phone_otp_mfa_session", history: records, owners: owners("identity/session/postgres", records), guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_phone_otp_mfa_v1", "sessions.session_credential_continuation_phone_otp_mfa_v1"}}}},
	), nil
}

// Continuation-origin replacements other owners install in their own ledgers.
var phoneOTPOriginSteps = map[string]bool{
	"identity_mfa_verification_continuations": true,
	"identity_mfa_username_continuations":     true,
	"identity_mfa_phone_continuations":        true,
	"identity_mfa_passkey_continuations":      true,
}

// phoneOTPContinuationOriginBase lays the identity_mfa history and the other
// ledgers' origin replacements, in installation order, into one ascending
// history. It only lets the native source derive which CHECK and purposes
// are installed; it is never run, and only the suffix's own two steps are
// kept. The suffixes keep their exact SQL under synthetic versions above
// identity_mfa, so a separate ledger's version cannot break the order.
func phoneOTPContinuationOriginBase(factors, origins []migrations.Migration) ([]migrations.Migration, error) {
	base := slices.Clone(factors)
	next := factors[len(factors)-1].Version()
	for _, step := range origins {
		next++
		if next >= phoneOTPMFAContinuationVersion {
			return nil, identity.InvalidInputError{Field: "reference_phone_otp_totp_migrations"}
		}
		renumbered, err := migrations.NewMigration(next, step.Name(), step.TransactionMode(), step.UpSQL(), step.DownSQL())
		if err != nil {
			return nil, err
		}
		base = append(base, renumbered)
	}
	return base, nil
}

// PhoneOTPMFAIndexMigrationSource returns the selected native-only index
// history for PhoneOTPMFAIndexMigrationNamespace. Apply it with a native
// runner that supports TransactionModeNone after the Reference histories.
func (s StoreSet) PhoneOTPMFAIndexMigrationSource() (migrations.Source, error) {
	f := s.state.features
	if f == nil || f.phoneOTPSignin == nil || f.phoneOTPSignin.totp == nil {
		return nil, identity.UnavailableError{}
	}
	return phoneOTPMFAIndexSource{}, nil
}

type phoneOTPMFAIndexSource struct{}

// Load rebuilds only the native factor prefix the index source validates and
// returns the single concurrent index step for its own namespace.
func (phoneOTPMFAIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	factors, err := (mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}).Load(ctx)
	if err != nil {
		return nil, err
	}
	steps, err := (mfapg.PhoneOTPMFAConfirmedTOTPIndexMigrationSource{Base: fixedMigrationSource(factors), Version: phoneOTPMFAIndexVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return steps[len(steps)-1:], nil
}
