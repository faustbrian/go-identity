package reference

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// Readiness requires the OAuth origin CHECK to admit every origin purpose the
// selected continuation histories installed, not only the OAuth signin.
func TestContinuationOriginPurposesCollectEverySelectedOrigin(t *testing.T) {
	step := func(version migrations.Version, sql string) migrations.Migration {
		t.Helper()
		m, err := migrations.NewMigration(version, "fixture", migrations.TransactionModeDefault, sql, "")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	catalog := []migrationHistory{
		{namespace: "identity_mfa", history: []migrations.Migration{step(1, `CREATE TABLE identity_mfa.continuations(origin_purpose text COLLATE "C" NOT NULL CHECK(origin_purpose='identity.magic-link.consume'));`), step(2, `ADD CONSTRAINT continuations_origin_purpose_check CHECK(origin_purpose IN('identity.magic-link.consume','identity.password.signin'));`)}},
		{namespace: "identity_passkey_mfa", history: []migrations.Migration{step(31, `ADD CONSTRAINT continuations_origin_purpose_passkey_v1 CHECK(origin_purpose IN('identity.magic-link.consume','identity.password.signin','identity.passkey.signin-verify'));`)}},
		{namespace: "identity_unrelated", history: []migrations.Migration{step(1, `CREATE TABLE x(purpose text CHECK (purpose IN ('identity.not.an.origin')))`)}},
		{namespace: "identity_mfa_user_anonymize_continuation_scope", history: []migrations.Migration{step(4, `AND CASE WHEN OLD.origin_purpose IN('identity.username.signin','identity.phone.password-signin') THEN 1 END`)}},
	}
	want := []string{"identity.magic-link.consume", "identity.oauth.callback", "identity.passkey.signin-verify", "identity.password.signin"}
	if got := continuationOriginPurposes(catalog); !slices.Equal(got, want) {
		t.Fatal("origin purposes", got)
	}
	// The base table's inline equality CHECK alone still yields its origin.
	only := []migrationHistory{{namespace: "identity_mfa", history: []migrations.Migration{step(1, `origin_purpose text COLLATE "C" NOT NULL CHECK(origin_purpose='identity.magic-link.consume'),`)}}}
	if got := continuationOriginPurposes(only); !slices.Equal(got, []string{"identity.magic-link.consume", "identity.oauth.callback"}) {
		t.Fatal("equality-form origin purposes", got)
	}
	if got := continuationOriginPurposes(nil); !slices.Equal(got, []string{"identity.oauth.callback"}) {
		t.Fatal("empty catalog purposes", got)
	}
}

// An earlier history's session record and continuation guards are satisfied
// by the OAuth MFA pair that replaced them, unless a clock lead in the same
// schema renames them again.
func TestSocialMFAReadinessGuardsFollowTheReplacedPair(t *testing.T) {
	history := migrationHistory{namespace: "identity_password_change_session"}
	guards := []migrationGuard{{schema: "session_store", constraints: []string{"sessions.session_record_binding_v9", "sessions.session_credential_continuation_v1", "sessions.other_check"}}, {schema: "other", constraints: []string{"sessions.session_record_binding_v9"}}}
	got := socialMFAReadinessGuards(history, guards, "session_store", "")
	if !slices.Equal(got[0].constraints, []string{"sessions.session_record_binding_oauth_mfa_v1", "sessions.session_credential_continuation_oauth_mfa_v1", "sessions.other_check"}) || !slices.Equal(got[1].constraints, guards[1].constraints) {
		t.Fatal("OAuth MFA remap", got)
	}
	if guards[0].constraints[0] != "sessions.session_record_binding_v9" {
		t.Fatal("remap mutated the catalog guards")
	}
	if got := socialMFAReadinessGuards(history, guards, "session_store", "session_store"); !slices.Equal(got[0].constraints, guards[0].constraints) {
		t.Fatal("remapped under a clock lead in the same schema")
	}
	if got := socialMFAReadinessGuards(migrationHistory{namespace: socialMFASessionHistory}, guards, "session_store", ""); !slices.Equal(got[0].constraints, guards[0].constraints) {
		t.Fatal("remapped the OAuth MFA history's own guards")
	}
}

// A refused OAuth MFA schema is incompatible, an unreadable one unavailable,
// and a passing check has no readiness code.
func TestOAuthMFASchemaReadinessCodes(t *testing.T) {
	for err, want := range map[error]ReadinessCode{
		nil:                       "",
		identity.ForbiddenError{}: "schema_incompatible",
		errors.Join(identity.ForbiddenError{}, sessionpg.ErrMFAClockLeadReplaced): "schema_incompatible",
		identity.UnavailableError{}: "schema_unavailable",
		context.DeadlineExceeded:    "schema_unavailable",
	} {
		if got := oauthMFASchemaReadiness(err); got != want {
			t.Fatal("OAuth MFA schema readiness code", err, got, want)
		}
	}
}

// Every TOTP-completing owner charges a capability counter only the MFA
// completion counter history admits; composing one without that history
// must refuse instead of answering unavailable on every attempt.
func TestMFACompletionCountersRequiredByEveryTOTPOwner(t *testing.T) {
	totp := &magicLinkTOTPService{}
	owners := map[string]*featureState{
		"magic link":   {magicTOTP: totp},
		"password":     {passwordTOTP: totp},
		"verification": {verificationTOTP: totp},
		"passkey":      {passkey: &passkeyState{totp: totp}},
		"username":     {username: &usernameState{totp: totp}},
		"phone":        {phoneSignin: &phoneSigninState{totp: totp}},
		"phone otp":    {phoneOTPSignin: &phoneOTPSigninState{totp: totp}},
		"oauth":        {socialOAuth: &socialOAuthState{signin: &socialSigninState{totp: totp}}},
	}
	without := []migrationHistory{{namespace: "identity_mfa"}, {namespace: "identity_registration_counters"}}
	with := append(slices.Clone(without), migrationHistory{namespace: "identity_mfa_counters"})
	for name, f := range owners {
		if err := requireMFACompletionCounters(f, without); err == nil {
			t.Fatal("a TOTP owner composed without the MFA completion counter history:", name)
		}
		if err := requireMFACompletionCounters(f, with); err != nil {
			t.Fatal("a TOTP owner with the MFA completion counter history was refused:", name, err)
		}
	}
	// Graphs without a TOTP-completing owner, including an OAuth signin that
	// selected no MFA, need no counter history.
	for name, f := range map[string]*featureState{"none": nil, "empty": {}, "oauth without mfa": {socialOAuth: &socialOAuthState{signin: &socialSigninState{}}}} {
		if err := requireMFACompletionCounters(f, without); err != nil {
			t.Fatal("a graph without a TOTP owner required the MFA counter history:", name, err)
		}
	}
}
