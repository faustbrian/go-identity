package reference

import (
	"context"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const (
	socialMFAContinuationHistory = "identity_oauth_mfa"
	socialMFASessionHistory      = "identity_oauth_mfa_session"
)

// socialMFAMigrationCatalog installs the OAuth signin continuation origin and
// the OAuth MFA session records when social signin selects MFA. The session
// expansion extends whichever record CHECK the histories above installed, so
// it follows every other session record expansion and precedes the MFA clock
// lead, which replaces it last.
func (s StoreSet) socialMFAMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.socialOAuth == nil || f.socialOAuth.signin == nil || f.socialOAuth.signin.totp == nil {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_social_mfa_migrations"}
	var base []migrations.Migration
	for _, h := range catalog {
		if h.namespace == socialMFAContinuationHistory || h.namespace == socialMFASessionHistory {
			return nil, invalid
		}
		if h.namespace == "identity_mfa" {
			base = h.history
		}
	}
	if len(base) == 0 {
		return nil, invalid
	}
	expand := base[len(base)-1].Version() + 1
	continuation, err := (mfapg.OAuthContinuationMigrationSource{Base: fixedMigrationSource(base), Version: expand, ValidationVersion: expand + 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	steps := continuation[len(continuation)-2:]
	catalog = append(catalog, migrationHistory{namespace: socialMFAContinuationHistory, history: steps, owners: map[migrations.Version]ModuleID{expand: "identity/mfa/postgres", expand + 1: "identity/mfa/postgres"}, guards: []migrationGuard{{version: expand, schema: "identity_mfa", constraints: []string{"continuations.continuations_origin_purpose_check", "continuations.continuations_origin_purpose_v2", "continuations.continuations_origin_purpose_username_v1", "continuations.continuations_origin_purpose_phone_v1", "continuations.continuations_origin_purpose_passkey_v1", "continuations.continuations_origin_purpose_phone_otp_v1"}, constraintValue: "identity.oauth.callback"}}})
	// The OAuth TOTP completion charges identity.mfa.totp-verify with a
	// capability dimension, which only the MFA completion counter history
	// (after its verification predecessor) admits. verificationFirst=true
	// selects those counter histories alone; the OAuth session history below
	// replaces the magic-link MFA session expansion.
	catalog, err = magicLinkTOTPRequiredMigrations(ctx, catalog, "", s.state.config.Schema, true)
	if err != nil {
		return nil, err
	}
	// Recovery-code completion charges identity.mfa.recovery-use with a
	// capability dimension only the recovery counter history admits. Its
	// session shapes are the OAuth MFA session records below, not the
	// password recovery session history.
	if f.socialOAuth.signin.recovery != nil && !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_mfa_recovery_counters" }) {
		catalog, err = recoveryCounterMigrationCatalog(ctx, catalog, s.state.config.Schema, f.email != nil && f.email.change != nil)
		if err != nil {
			return nil, err
		}
	}
	schema := f.socialOAuth.signin.sessionSchema
	sessions, err := (sessionpg.OAuthMFAMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// An OAuth-only graph has no native MFA issuance history; the completion
	// purposes extend the OAuth signin issuance CHECK, after every other
	// issuance expansion.
	issuance, err := (sessionpg.OAuthMFAIssuanceV2MigrationSource{Schema: schema, Version: 3, ValidationVersion: 4, CutoverVersion: 5}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owner := ModuleID("identity/session/postgres")
	return append(catalog, migrationHistory{namespace: socialMFASessionHistory, history: append(sessions, issuance...), owners: map[migrations.Version]ModuleID{1: owner, 2: owner, 3: owner, 4: owner, 5: owner}, guards: []migrationGuard{
		{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_oauth_mfa_v1", "sessions.session_credential_continuation_oauth_mfa_v1"}},
		{version: 5, schema: schema, constraints: []string{socialMFAIssuanceGuard}},
	}}), nil
}

// continuationOriginPurposes is every origin purpose the selected
// continuation histories declare, plus the OAuth signin origin. The single
// installed origin CHECK must admit all of them; containing the OAuth origin
// alone is not enough. The set comes from mfa/postgres's declared per-step
// list, never the steps' SQL, so a format()-built origin counts and another
// table's CHECK does not; a selected step that changes the origin CHECK
// without a declaration returns ok false, and readiness refuses.
func continuationOriginPurposes(catalog []migrationHistory) ([]string, bool) {
	var steps []migrations.Migration
	for _, h := range catalog {
		steps = append(steps, h.history...)
	}
	purposes, ok := mfapg.ContinuationOriginPurposes(steps)
	if !ok {
		return nil, false
	}
	if !slices.Contains(purposes, "identity.oauth.callback") {
		purposes = append(purposes, "identity.oauth.callback")
		slices.Sort(purposes)
	}
	return purposes, true
}

// requireOAuthContinuationPurposes refuses readiness unless the one validated
// origin CHECK admits every expected purpose.
func requireOAuthContinuationPurposes(ctx context.Context, state *storeState, catalog []migrationHistory) (bool, error) {
	rows, err := state.pool.Raw().Query(ctx, `SELECT c.convalidated,pg_catalog.pg_get_constraintdef(c.oid)
FROM pg_catalog.pg_constraint c
WHERE c.conrelid='identity_mfa.continuations'::pg_catalog.regclass AND c.contype='c'
AND c.conname IN ('continuations_origin_purpose_check','continuations_origin_purpose_v2','continuations_origin_purpose_username_v1','continuations_origin_purpose_phone_v1','continuations_origin_purpose_passkey_v1','continuations_origin_purpose_phone_otp_v1')`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var definitions []string
	validated := true
	for rows.Next() {
		var valid bool
		var definition string
		if err := rows.Scan(&valid, &definition); err != nil {
			return false, err
		}
		validated = validated && valid
		definitions = append(definitions, definition)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if !validated || len(definitions) != 1 {
		return false, nil
	}
	// Fail closed: only the equality and ANY-list disjunctions the histories
	// install parse, so an exclusion that names a purpose cannot pass.
	admitted, ok := sessionpg.ParseCheckValueSet(definitions[0], "origin_purpose")
	if !ok {
		return false, nil
	}
	expected, declared := continuationOriginPurposes(catalog)
	if !declared {
		return false, nil
	}
	for _, purpose := range expected {
		if _, found := admitted[purpose]; !found {
			return false, nil
		}
	}
	return true, nil
}

// socialMFACatalogSchema is the session schema the OAuth MFA session expansion
// selected, or empty.
func socialMFACatalogSchema(catalog []migrationHistory) string {
	for _, history := range catalog {
		if history.namespace == socialMFASessionHistory && len(history.guards) != 0 {
			return history.guards[0].schema
		}
	}
	return ""
}

// socialMFAReadinessGuards requires the OAuth MFA record and continuation pair
// in place of every record and continuation CHECK an earlier history of that
// schema names: the expansion replaces them under new names. A clock lead in
// the same schema renames them again and is applied by its own remapping, so
// this applies only when clockLead is not that schema. The issuance CHECK is
// remapped with every other final issuance expansion in readinessCatalogGuards.
func socialMFAReadinessGuards(history migrationHistory, guards []migrationGuard, schema, clockLead string) []migrationGuard {
	if schema == "" || schema == clockLead || history.namespace == socialMFASessionHistory {
		return guards
	}
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, constraint := range guards[i].constraints {
			switch {
			case strings.HasPrefix(constraint, sessionRecordConstraintPrefix):
				guards[i].constraints[j] = "sessions.session_record_binding_oauth_mfa_v1"
			case strings.HasPrefix(constraint, sessionContinuationGuardPrefix):
				guards[i].constraints[j] = "sessions.session_credential_continuation_oauth_mfa_v1"
			}
		}
	}
	return guards
}

const socialMFAIssuanceGuard = "session_issuances.session_issuances_purpose_oauth_mfa_v2"
