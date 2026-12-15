package reference

import (
	"context"
	"slices"
	"strings"

	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	phoneSignupRegistrationPurpose     = "registration_bindings.identity_registration_purpose_v5"
	phoneSignupRegistrationDisposition = "registration_bindings.identity_registration_disposition_v5"
	phoneSignupSessionPurpose          = "session_issuances.session_issuances_purpose_phone_signup_v1"
)

func (s StoreSet) phoneSignupNormalizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.phoneSignup == nil {
		return catalog, nil
	}
	var base []migrations.Migration
	for _, step := range catalog[0].history {
		if catalog[0].owners[step.Version()] == "identity/postgres" {
			base = append(base, step)
		}
	}
	// This is the existing physical namespace used by phone, username and
	// enterprise selectors. Publish one history here before any of those
	// selectors can add a duplicate normalization migration. The online pair
	// precedes username registration's permanently allocated version 1801.
	const onlineVersion, validationVersion, legacyVersion = 1798, 1799, 1800
	var source migrations.Source = kernel.IdentifierNormalizationOnlineMigrationSource{Base: fixedMigrationSource(base), Version: onlineVersion, ValidationVersion: validationVersion}
	version := migrations.Version(onlineVersion)
	if f.phoneSignup.legacyNormalization {
		source = kernel.IdentifierNormalizationMigrationSource{Base: fixedMigrationSource(base), Version: legacyVersion}
		version = legacyVersion
	}
	steps, err := source.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, phoneSignupHistory("identity_username_kernel", "identity/postgres", steps[len(base):], migrationGuard{
		version: version, schema: "identity", columns: []string{"identifiers.normalization_profile", "identifiers.normalization_version"},
		constraints: []string{"identifiers.identity_identifier_normalization_binding"},
	})), nil
}

func (s StoreSet) phoneSignupMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.phoneSignup == nil {
		return catalog, nil
	}
	p := f.phoneSignup
	otpSchema := f.migrations.otpSchema
	if !p.legacyCustody {
		steps, err := (otppg.ConsumingOnlineMigrationSource{Schema: otpSchema, Version: 1, ValidationVersion: 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, phoneSignupHistory("identity_otp_consuming_online", "identity/otp/postgres", steps, migrationGuard{
			version: 1, schema: otpSchema, columns: []string{"challenges.consumer_envelope", "challenges.consumer_owner", "challenges.consumer_record_requirement", "challenges.consumer_subject_requirement"},
			constraints: []string{"challenges.otp_original_custody"}, functions: []string{"guard_original_custody"},
		}))
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_phone_otp" }) {
		const check = "challenges.challenges_purpose_v2"
		if p.legacyPhonePurpose {
			steps, err := (otppg.PhonePurposeMigrationSource{Schema: otpSchema, Version: 1}).Load(ctx)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, phoneSignupHistory("identity_phone_otp", "identity/otp/postgres", steps, migrationGuard{
				version: 1, schema: otpSchema, constraints: []string{check}, constraintValue: "phone-verification",
			}))
		} else {
			steps, err := (otppg.PhonePurposeOnlineMigrationSource{Schema: otpSchema, Version: 1, ValidationVersion: 2}).Load(ctx)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, phoneSignupHistory("identity_phone_otp_online", "identity/otp/postgres", steps, migrationGuard{
				version: 1, schema: otpSchema, constraints: []string{check}, constraintValue: "phone-verification",
			}))
		}
	}
	var base []migrations.Migration
	for _, h := range catalog {
		switch h.namespace {
		case "", "identity_registration", "identity_magiclink_registration", "identity_username_kernel", "identity_username_registration", "identity_passkey_signup_kernel":
			for _, step := range h.history {
				if h.owners[step.Version()] == "identity/postgres" {
					base = append(base, step)
				}
			}
		}
	}
	// These versions extend only the selected registration predecessor chain;
	// unrelated high-numbered kernel histories are not part of this source.
	creation, err := (kernel.PhoneSignupCreationOnlineMigrationSource{Base: fixedMigrationSource(base), Version: 1860, ValidationVersion: 1861}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, phoneSignupHistory("identity_phone_signup_creation", "identity/postgres", creation[len(base):], migrationGuard{
		version: 1860, schema: "identity", constraints: []string{phoneSignupRegistrationPurpose, phoneSignupRegistrationDisposition},
	}))
	schema := f.migrations.signinSchema
	issue, err := (sessionpg.PhoneSignupIssuanceMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2, PreviousConstraint: sessionIssuancePredecessor(catalog, schema)}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, phoneSignupHistory("identity_phone_signup_session", "identity/session/postgres", issue, migrationGuard{
		version: 1, schema: schema, constraints: []string{phoneSignupSessionPurpose},
	})), nil
}

func phoneSignupHistory(namespace string, owner ModuleID, steps []migrations.Migration, guard migrationGuard) migrationHistory {
	h := migrationHistory{namespace: namespace, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)), guards: []migrationGuard{guard}}
	for _, step := range steps {
		h.owners[step.Version()] = owner
	}
	return h
}

func phoneSignupReadinessGuards(state *storeState, guards []migrationGuard) []migrationGuard {
	if state.features == nil || state.features.phoneSignup == nil {
		return guards
	}
	guards = slices.Clone(guards)
	for i := range guards {
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			switch {
			case guards[i].schema == state.features.migrations.signinSchema && strings.HasPrefix(name, "session_issuances.session_issuances_purpose_"):
				guards[i].constraints[j] = phoneSignupSessionPurpose
			case guards[i].schema == "identity" && strings.HasPrefix(name, "registration_bindings.identity_registration_purpose"):
				guards[i].constraints[j] = phoneSignupRegistrationPurpose
			case guards[i].schema == "identity" && strings.HasPrefix(name, "registration_bindings.identity_registration_disposition"):
				guards[i].constraints[j] = phoneSignupRegistrationDisposition
			}
		}
	}
	return guards
}
