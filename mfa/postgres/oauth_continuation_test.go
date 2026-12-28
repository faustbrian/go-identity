package mfapostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

const oauthTestSigninID identity.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ"

// These are the original-profile gates used after protected Work admission;
// constructing projections authenticates neither the signin nor a factor.
func oauthContinuationTestFixture(t *testing.T, change func(*mfa.ContinuationSpec)) (mfa.PartialAuthContinuation, identity.CommandBinding, kernel.MFAContinuationPlan) {
	t.Helper()
	s, _ := continuationFixture(t).Bindings()
	s.OAuthCommandID = oauthTestSigninID
	s.PrimaryProofID = auth.ProofID(oauthTestSigninID)
	s.AllowedMethods = []string{"otp", "recovery-code", "totp"}
	s.OAuthCredential = mfa.OAuthCredentialBinding{CredentialID: "BAQEBAQEBAQEBAQEBAQEBA", CredentialVersion: 1, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1, GlobalAuthorityVersion: 1, TenantAuthorityVersion: 1}
	b := identity.CommandBinding{CommandID: "BQUFBQUFBQUFBQUFBQUFBQ", TenantID: s.TenantID, AnonymousFlowID: string(s.SourcePreAuthID), RecordID: string(oauthTestSigninID)}
	c, err := mfa.NewPartialAuthContinuation(s)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := c.ScopeDigest()
	plan := kernel.MFAContinuationPlan{ID: identity.CommandID(s.ID), UserID: identity.UserID(s.SubjectID), ScopeDigest: digest, PolicyVersion: s.PolicyVersion, FactorVersion: s.FactorVersion, IssuedAt: s.IssuedAt, ExpiresAt: s.ExpiresAt}
	if change != nil {
		change(&s)
		if c, err = mfa.NewPartialAuthContinuation(s); err != nil {
			t.Fatal("invalid denial fixture", err)
		}
	}
	return c, b, plan
}

func TestOAuthContinuationRetainsTheOriginalSignin(t *testing.T) {
	c, b, plan := oauthContinuationTestFixture(t, nil)
	if !oauthContinuationMatches(c, b, plan) {
		t.Fatal("original OAuth continuation denied")
	}
	s, _ := c.Bindings()
	if legacyPrimaryContinuationOrigin(s) {
		t.Fatal("legacy password or magic-link owner adopted the OAuth origin")
	}
	encoded, err := encodeContinuationScope(c)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	restored, err := decodeContinuationScope(encoded, plan.ScopeDigest, mfa.Challenged, 2, s.MaxAttempts-1)
	if err != nil {
		t.Fatal("stored OAuth original cannot be restored", err)
	}
	payload, err := restored.CapabilityPayload("https://issuer.test")
	if err != nil || payload.CorrelationID != string(oauthTestSigninID) {
		t.Fatal("restored child lost its signin correlation", err)
	}
}

func TestOAuthContinuationRefusesSubstitution(t *testing.T) {
	for name, change := range map[string]func(*mfa.ContinuationSpec){
		"no origin": func(s *mfa.ContinuationSpec) {
			s.OAuthCommandID, s.OAuthCredential = "", mfa.OAuthCredentialBinding{}
		},
		"another signin": func(s *mfa.ContinuationSpec) {
			s.OAuthCommandID, s.PrimaryProofID = "AgICAgICAgICAgICAgICAg", "AgICAgICAgICAgICAgICAg"
		},
		"another browser": func(s *mfa.ContinuationSpec) { s.SourcePreAuthID = "BgYGBgYGBgYGBgYGBgYGBg" },
		"another user":    func(s *mfa.ContinuationSpec) { s.SubjectID = "BwcHBwcHBwcHBwcHBwcHBw" },
		"factor epoch":    func(s *mfa.ContinuationSpec) { s.FactorVersion++ },
		"expiry":          func(s *mfa.ContinuationSpec) { s.ExpiresAt = s.ExpiresAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			c, b, plan := oauthContinuationTestFixture(t, change)
			if oauthContinuationMatches(c, b, plan) {
				t.Fatal("substituted OAuth continuation accepted")
			}
		})
	}
	c, b, plan := oauthContinuationTestFixture(t, nil)
	b.CommandID = oauthTestSigninID
	if oauthContinuationMatches(c, b, plan) {
		t.Fatal("the signin command persisted its own continuation")
	}
	c, b, plan = oauthContinuationTestFixture(t, nil)
	b.RecordID = "AgICAgICAgICAgICAgICAg"
	if oauthContinuationMatches(c, b, plan) {
		t.Fatal("a challenge recorded under another signin persisted this continuation")
	}
}

func TestOAuthContinuationPersistenceRequiresOwnedWork(t *testing.T) {
	c, _, _ := oauthContinuationTestFixture(t, nil)
	if err := PersistOAuthContinuation(context.Background(), kernel.Work{}, nil, identity.Command{}, c); err == nil {
		t.Fatal("unowned persistence accepted")
	}
	for _, methods := range [][]string{nil, {}, {"sms"}, {"totp", "totp"}, {"totp", "otp", "recovery-code", "security-key", "passkey"}} {
		if err := RequireOAuthChallengeFactors(context.Background(), kernel.Work{}, nil, identity.Command{}, "user", 1, methods); err == nil {
			t.Fatal("invalid factor selection accepted", methods)
		}
	}
	for _, ctx := range []context.Context{nil, context.Background()} {
		if status, err := RecoverOAuthContinuation(ctx, kernel.RecoveryWork{}, nil); err == nil || status != kernel.RecoveryUnknown {
			t.Fatal("unowned recovery classified a historical effect")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if status, err := RecoverOAuthContinuation(ctx, kernel.RecoveryWork{}, nil); status != kernel.RecoveryUnknown || !errors.Is(err, context.Canceled) {
		t.Fatal("recovery lost cancellation or produced outcome evidence", err)
	}
}

func TestOAuthContinuationScopeErasureAcceptsOnlyItsSignin(t *testing.T) {
	c, _, _ := oauthContinuationTestFixture(t, nil)
	s, _ := c.Bindings()
	wire, err := encodeContinuationScope(c)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	digest, _ := c.ScopeDigest()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: s.TenantID, UserID: identity.UserID(s.SubjectID)}
	signin := []byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	primary, err := validateContinuationScopeForErasure(scope, string(s.ID), string(s.SourcePreAuthID), oauthSigninPurpose, signin, digest[:], wire, int32(s.MaxAttempts), s.IssuedAt, s.ExpiresAt)
	if err != nil || primary != ([32]byte{}) {
		t.Fatal("OAuth continuation blocked account erasure", err)
	}
	for _, purpose := range []string{"identity.passkey.signin-verify", "identity.password.signin", "identity.magic-link.consume", "identity.email.verification-signin"} {
		if _, err := validateContinuationScopeForErasure(scope, string(s.ID), string(s.SourcePreAuthID), purpose, signin, digest[:], wire, int32(s.MaxAttempts), s.IssuedAt, s.ExpiresAt); err == nil {
			t.Fatal("OAuth continuation erased under another origin", purpose)
		}
	}
	other := []byte{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
	if _, err := validateContinuationScopeForErasure(scope, string(s.ID), string(s.SourcePreAuthID), oauthSigninPurpose, other, digest[:], wire, int32(s.MaxAttempts), s.IssuedAt, s.ExpiresAt); err == nil {
		t.Fatal("OAuth continuation erased under another signin command")
	}
}

func TestOAuthContinuationMigrationRetainsHistoryAndPurposes(t *testing.T) {
	ctx := t.Context()
	base := ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	prior, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := OAuthContinuationMigrationSource{Base: base, Version: 3, ValidationVersion: 4}
	history, err := source.Load(ctx)
	if err != nil || len(history) != len(prior)+2 {
		t.Fatal("valid forward OAuth extension denied", err)
	}
	for i := range prior {
		if history[i].UpSQL() != prior[i].UpSQL() || history[i].Version() != prior[i].Version() {
			t.Fatal("installed migration changed")
		}
	}
	expand, validate := history[len(prior)], history[len(prior)+1]
	if expand.Name() != "identity_mfa_oauth_continuations_expand" || validate.Name() != "identity_mfa_oauth_continuations_validate" || expand.DownSQL() != "" || validate.DownSQL() != "" {
		t.Fatal("OAuth expansion shape changed")
	}
	if !strings.Contains(expand.UpSQL(), "CHECK ((%s) OR origin_purpose=%L) NOT VALID") || !strings.Contains(expand.UpSQL(), "'continuations_origin_purpose_phone_otp_v1'") {
		t.Fatal("expansion does not extend every known installed predicate in place")
	}
	for _, bad := range []OAuthContinuationMigrationSource{
		{}, {Base: base, Version: 3}, {Base: base, Version: 2, ValidationVersion: 4},
		{Base: base, Version: 3, ValidationVersion: migrations.Version(^uint64(0))},
		{Base: MigrationSource{Version: 1}, Version: 3, ValidationVersion: 4},
		{Base: migrationList(history), Version: 5, ValidationVersion: 6},
	} {
		if _, err := bad.Load(ctx); err == nil {
			t.Fatal("invalid, tableless, repeated or unordered OAuth source accepted")
		}
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := source.Load(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled migration loaded", err)
	}
}

type migrationList []migrations.Migration

func (l migrationList) Load(ctx context.Context) ([]migrations.Migration, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return append([]migrations.Migration(nil), l...), nil
}

// Every older fixed-list origin expansion either preserves the in-place OAuth
// origin or refuses to follow it. Each loads over its ordinary predecessors
// and is refused over the same predecessors plus the OAuth expansion.
func TestOlderOriginExpansionsRefuseToFollowOAuth(t *testing.T) {
	ctx := t.Context()
	table := ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	password := PasswordContinuationMigrationSource{Base: table, Version: 3}
	verification := VerificationContinuationMigrationSource{Base: password, Version: 4}
	username := UsernameContinuationMigrationSource{Base: verification, Version: 5, VerificationSignin: true}
	phone := PhoneContinuationMigrationSource{Base: username, Version: 6, VerificationSignin: true, UsernameSignin: true}
	passkey := PasskeyContinuationMigrationSource{Base: phone, Version: 7, PasswordSignin: true, VerificationSignin: true, UsernameSignin: true, PhoneSignin: true}
	withOAuth := func(base migrations.Source) migrations.Source {
		return OAuthContinuationMigrationSource{Base: base, Version: 20, ValidationVersion: 21}
	}
	for _, step := range []struct {
		name  string
		after func(migrations.Source) migrations.Source
		base  migrations.Source
	}{
		{"password", func(b migrations.Source) migrations.Source {
			return PasswordContinuationMigrationSource{Base: b, Version: 30}
		}, table},
		{"verification", func(b migrations.Source) migrations.Source {
			return VerificationContinuationMigrationSource{Base: b, Version: 30}
		}, password},
		{"username", func(b migrations.Source) migrations.Source {
			return UsernameContinuationMigrationSource{Base: b, Version: 30, VerificationSignin: true}
		}, verification},
		{"phone", func(b migrations.Source) migrations.Source {
			return PhoneContinuationMigrationSource{Base: b, Version: 30, VerificationSignin: true, UsernameSignin: true}
		}, username},
		{"passkey", func(b migrations.Source) migrations.Source {
			return PasskeyContinuationMigrationSource{Base: b, Version: 30, PasswordSignin: true, VerificationSignin: true, UsernameSignin: true, PhoneSignin: true}
		}, phone},
		{"phone-otp", func(b migrations.Source) migrations.Source {
			return PhoneOTPContinuationMigrationSource{Base: b, Version: 30, ValidationVersion: 31}
		}, passkey},
	} {
		t.Run(step.name, func(t *testing.T) {
			if _, err := step.after(step.base).Load(ctx); err != nil {
				t.Fatal("ordinary predecessor order refused", err)
			}
			if history, err := step.after(withOAuth(step.base)).Load(ctx); err == nil || history != nil {
				t.Fatal("older expansion followed the OAuth origin and would drop it")
			}
		})
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if err := RequireOAuthContinuationSchema(nil, nil); err == nil {
		t.Fatal("readiness accepted no pool")
	}
}

func TestOAuthContinuationRecoveryReadsOnlyTheOAuthOrigin(t *testing.T) {
	c, b, plan := oauthContinuationTestFixture(t, nil)
	_ = c
	var sql string
	query := func(_ context.Context, text string, _ []any, _ ...any) error {
		sql = text
		return pgx.ErrNoRows
	}
	status, err := recoverOAuthContinuation(context.Background(), query, b, plan)
	if err != nil || status != kernel.RecoveryNotCommitted {
		t.Fatal("missing OAuth continuation did not vote noncommit", err)
	}
	if !strings.Contains(sql, "c.origin_purpose='identity.oauth.callback'") {
		t.Fatal("recovery could read a continuation of another origin by its ID")
	}
}

// A continuation stored before the OAuth credential binding still decodes for
// erasure but never completes, and nothing persists a new unbound one.
func TestOAuthContinuationWithoutBindingNeverCompletes(t *testing.T) {
	bound, _, _ := oauthContinuationTestFixture(t, nil)
	if requireCompletableOAuthScope(bound) != nil {
		t.Fatal("a bound OAuth continuation was refused")
	}
	legacy, _, _ := oauthContinuationTestFixture(t, func(s *mfa.ContinuationSpec) { s.OAuthCredential = mfa.OAuthCredentialBinding{} })
	if requireCompletableOAuthScope(legacy) == nil {
		t.Fatal("an unbound OAuth continuation could complete")
	}
	s, _ := legacy.Bindings()
	if completableOAuthSpec(s) {
		t.Fatal("an unbound OAuth spec reported completable")
	}
	plain, _ := continuationFixture(t).Bindings()
	if !completableOAuthSpec(plain) {
		t.Fatal("a non-OAuth continuation was refused")
	}
}
