package reference

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// Readiness requires the OAuth origin CHECK to admit every origin purpose the
// selected continuation histories declare, not only the OAuth signin, and
// reads that set from the declared native steps rather than their SQL.
func TestContinuationOriginPurposesCollectEverySelectedOrigin(t *testing.T) {
	step := func(version migrations.Version, name, sql string) migrations.Migration {
		t.Helper()
		m, err := migrations.NewMigration(version, name, migrations.TransactionModeDefault, sql, "")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	native, err := (mfapg.PasskeyContinuationMigrationSource{Base: mfapg.PasswordContinuationMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4, PasswordSignin: true}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog := []migrationHistory{
		{namespace: "identity_mfa", history: native},
		{namespace: "identity_unrelated", history: []migrations.Migration{step(1, "unrelated", `CREATE TABLE x(purpose text CHECK (purpose IN ('identity.not.an.origin')))`)}},
		{namespace: "identity_mfa_user_anonymize_continuation_scope", history: []migrations.Migration{step(4, "scope", `AND CASE WHEN OLD.origin_purpose IN('identity.username.signin','identity.phone.password-signin') THEN 1 END`)}},
	}
	want := []string{"identity.magic-link.consume", "identity.oauth.callback", "identity.passkey.signin-verify", "identity.password.signin"}
	if got, ok := continuationOriginPurposes(catalog); !ok || !slices.Equal(got, want) {
		t.Fatal("origin purposes", got)
	}
	if got, ok := continuationOriginPurposes(nil); !ok || !slices.Equal(got, []string{"identity.oauth.callback"}) {
		t.Fatal("empty catalog purposes", got)
	}
	// An origin CHECK change no native step declares is refused, not guessed.
	undeclared := append(slices.Clone(catalog), migrationHistory{namespace: "operator", history: []migrations.Migration{step(9, "operator_origin", `ALTER TABLE identity_mfa.continuations DROP CONSTRAINT continuations_origin_purpose_passkey_v1, ADD CONSTRAINT continuations_origin_purpose_passkey_v1 CHECK(true);`)}})
	if got, ok := continuationOriginPurposes(undeclared); ok || got != nil {
		t.Fatal("an undeclared origin step was guessed", got)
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
	// Recovery-code and secondary-OTP completions need their own counter
	// histories, beside any TOTP owner's.
	for name, row := range map[string]struct {
		f        *featureState
		required string
	}{
		"recovery":       {&featureState{passwordRecovery: totp}, "identity_mfa_recovery_counters"},
		"oauth recovery": {&featureState{socialOAuth: &socialOAuthState{signin: &socialSigninState{recovery: totp}}}, "identity_mfa_recovery_counters"},
		"otp":            {&featureState{passwordOTP: &PasswordOTPLoginCompletionService{}}, "identity_mfa_otp_counters"},
	} {
		if err := requireMFACompletionCounters(row.f, with); err == nil {
			t.Fatal("a completion owner composed without its counter history:", name)
		}
		if err := requireMFACompletionCounters(row.f, append(slices.Clone(with), migrationHistory{namespace: row.required})); err != nil {
			t.Fatal("a completion owner with its counter history was refused:", name, err)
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

// The literal pg_get_constraintdef renderings of the installed origin and
// issuance CHECKs in the OAuth MFA Reference graph (PostgreSQL 18) parse to
// exactly their value sets, so a rendering change fails here before
// readiness refuses a real graph.
func TestOAuthMFAInstalledCheckRenderingsParse(t *testing.T) {
	for _, row := range []struct {
		definition, column string
		want               []string
	}{
		{
			definition: `CHECK (((origin_purpose = 'identity.magic-link.consume'::text) OR (origin_purpose = 'identity.oauth.callback'::text)))`,
			column:     "origin_purpose",
			want:       []string{"identity.magic-link.consume", "identity.oauth.callback"},
		},
		{
			definition: `CHECK (((purpose = ANY (ARRAY['identity.session.issue'::text, 'identity.otp.signin'::text, 'identity.password.signin'::text])) OR (purpose = 'identity.oauth.callback'::text) OR (purpose = ANY (ARRAY['identity.mfa.totp-verify'::text, 'identity.mfa.otp-verify'::text, 'identity.mfa.recovery-use'::text, 'identity.mfa.security-key-assert-verify'::text]))))`,
			column:     "purpose",
			want:       []string{"identity.mfa.otp-verify", "identity.mfa.recovery-use", "identity.mfa.security-key-assert-verify", "identity.mfa.totp-verify", "identity.oauth.callback", "identity.otp.signin", "identity.password.signin", "identity.session.issue"},
		},
	} {
		admitted, ok := sessionpg.ParseCheckValueSet(row.definition, row.column)
		got := make([]string, 0, len(admitted))
		for value := range admitted {
			got = append(got, value)
		}
		slices.Sort(got)
		if !ok || !slices.Equal(got, row.want) {
			t.Fatal("installed CHECK rendering did not parse to its value set", row.column, got)
		}
	}
}

// The refusal runs where the catalog is assembled: a graph whose TOTP owner
// is composed without its migration selection fails migrationCatalog with
// the named field, which readiness and migration planning both call.
func TestMigrationCatalogRefusesTOTPOwnerWithoutMFACounters(t *testing.T) {
	migrations := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", signinSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment"}
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: migrations, magicTOTP: &magicLinkTOTPService{}}}}
	_, err := stores.migrationCatalog(t.Context())
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_mfa_completion_counters" {
		t.Fatal("migrationCatalog admitted a TOTP owner without the MFA counter history", err, invalid.Field)
	}
	// The same owners with their migration selections assemble the catalog.
	selected := mfaClockLeadFixture()
	selected.state.features.passwordTOTP = &magicLinkTOTPService{}
	selected.state.features.passwordRecovery = &magicLinkTOTPService{}
	selected.state.features.passwordOTP = &PasswordOTPLoginCompletionService{}
	if _, err := selected.migrationCatalog(t.Context()); err != nil {
		t.Fatal("migrationCatalog refused owners with their counter histories", err)
	}
}

// signin-token never advertises an OAuth MFA method whose HTTP arm is not
// composed, and no OAuth arm is selected for a method it never offers.
func TestOAuthMFAArmsCoverEveryAdvertisedMethod(t *testing.T) {
	graph := func(methods []string, h *HTTPMFAConfiguration, token bool) StoreConfiguration {
		return StoreConfiguration{SocialOAuth: &SocialOAuthConfiguration{Signin: &SocialOAuthSigninConfiguration{MFA: &SocialOAuthMFAConfiguration{Challenge: oauthpg.SigninMFAConfig{AllowedMethods: methods}}}}, HTTPSocialOAuth: &HTTPSocialOAuthConfiguration{SigninToken: token}, HTTPMFA: h}
	}
	callback := func(methods []string, h *HTTPMFAConfiguration) StoreConfiguration {
		c := graph(methods, h, false)
		c.HTTPSocialOAuth.Callback = true
		return c
	}
	popup := func(methods []string, h *HTTPMFAConfiguration) StoreConfiguration {
		c := graph(methods, h, false)
		c.HTTPSocialOAuth.Popup = true
		return c
	}
	for name, row := range map[string]struct {
		c    StoreConfiguration
		want bool
	}{
		"totp with its arm":           {graph([]string{"totp"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true}, true), true},
		"recovery with both arms":     {graph([]string{"totp", "recovery-code"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true, OAuthRecoveryUse: true}, true), true},
		"recovery without its arm":    {graph([]string{"totp", "recovery-code"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true}, true), false},
		"recovery arm, never offered": {graph([]string{"totp"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true, OAuthRecoveryUse: true}, true), false},
		"no HTTP MFA at all":          {graph([]string{"totp"}, nil, true), false},
		"no delivering mode":          {graph([]string{"totp", "recovery-code"}, nil, false), false},
		"callback with both arms":     {callback([]string{"totp", "recovery-code"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true, OAuthRecoveryUse: true}), true},
		"callback without its arms":   {callback([]string{"totp"}, nil), false},
		"no social http":              {StoreConfiguration{SocialOAuth: &SocialOAuthConfiguration{Signin: &SocialOAuthSigninConfiguration{MFA: &SocialOAuthMFAConfiguration{}}}}, true},
		"popup with both arms":        {popup([]string{"totp", "recovery-code"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true, OAuthRecoveryUse: true}), true},
		"popup without its arms":      {popup([]string{"totp", "recovery-code"}, nil), false},
		"popup recovery without arm":  {popup([]string{"totp", "recovery-code"}, &HTTPMFAConfiguration{OAuthTOTPVerify: true}), false},
	} {
		if err := requireOAuthMFAArms(row.c); (err == nil) != row.want {
			t.Fatal("OAuth MFA arm coverage", name, err)
		}
	}
}

// The OAuth signin's AllowedMethods name "recovery-code" only when its
// recovery-code completion is composed, and TOTP alone otherwise.
func TestOAuthMFAMethodsFollowComposedCompletions(t *testing.T) {
	if got := (SocialOAuthMFAConfiguration{}).composedMethods(); !slices.Equal(got, []string{"totp"}) {
		t.Fatal("recovery-code admitted without its completion", got)
	}
	if got := (SocialOAuthMFAConfiguration{Recovery: &PasswordRecoveryConfiguration{}}).composedMethods(); !slices.Equal(got, []string{"totp", "recovery-code"}) {
		t.Fatal("composed recovery-code completion not selectable", got)
	}
}

// An OAuth signin that composes recovery-code completion installs the
// recovery counter history itself, exactly once, and still exactly once when
// password recovery already installed it.
func TestOAuthRecoveryInstallsRecoveryCountersOnce(t *testing.T) {
	for name, passwordRecovery := range map[string]bool{"oauth recovery only": false, "with password recovery": true} {
		stores := mfaClockLeadFixture()
		// Password OTP also installs the recovery counters, so the OAuth-only
		// graph selects neither.
		stores.state.features.migrations.passwordRecovery, stores.state.features.migrations.passwordOTP = passwordRecovery, passwordRecovery
		stores.state.features.passwordTOTP = &magicLinkTOTPService{}
		if passwordRecovery {
			stores.state.features.passwordRecovery = &magicLinkTOTPService{}
		}
		base, err := stores.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(name, err)
		}
		if passwordRecovery != slices.ContainsFunc(base, func(h migrationHistory) bool { return h.namespace == "identity_mfa_recovery_counters" }) {
			t.Fatal("base catalog recovery counters do not follow password recovery:", name)
		}
		stores.state.features.socialOAuth = &socialOAuthState{signin: &socialSigninState{sessionSchema: "session_store", totp: &magicLinkTOTPService{}, recovery: &magicLinkTOTPService{}}}
		catalog, err := stores.socialMFAMigrationCatalog(t.Context(), base)
		if err != nil {
			t.Fatal(name, err)
		}
		count := 0
		for _, h := range catalog {
			if h.namespace == "identity_mfa_recovery_counters" {
				count++
			}
		}
		if count != 1 {
			t.Fatal("recovery counter history installs", count, "times:", name)
		}
	}
}

// Every MFA continuation owner requires the kernel command schema at startup;
// a graph without one does not.
func TestContinuationOwnersRequireKernelSchema(t *testing.T) {
	totp := &magicLinkTOTPService{}
	for name, f := range map[string]*featureState{
		"password totp":    {passwordTOTP: totp},
		"oauth totp":       {socialOAuth: &socialOAuthState{signin: &socialSigninState{totp: totp}}},
		"passkey totp":     {passkey: &passkeyState{totp: totp}},
		"phone totp":       {phoneSignin: &phoneSigninState{totp: totp}},
		"password otp":     {passwordOTP: &PasswordOTPLoginCompletionService{}},
		"password recover": {passwordRecovery: totp},
		"security key":     {securityKeyCompletion: &passwordpg.SecurityKeyCompletionService{}},
		"scope sweep":      {userAnonymization: &userAnonymizationState{mfaContinuationScopeSelection: &kernel.UserAnonymizeConsumerSelection{}}},
	} {
		if !composesContinuationOwner(f) {
			t.Fatal("a continuation owner skipped the kernel schema check:", name)
		}
	}
	for name, f := range map[string]*featureState{"none": nil, "empty": {}, "oauth without mfa": {socialOAuth: &socialOAuthState{signin: &socialSigninState{}}}, "anonymization without the sweep": {userAnonymization: &userAnonymizationState{}}} {
		if composesContinuationOwner(f) {
			t.Fatal("a graph without continuation owners required the kernel schema:", name)
		}
	}
}
