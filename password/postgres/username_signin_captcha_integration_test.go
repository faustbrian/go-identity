//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestNativeUsernameSigninCaptchaActivationIntegration(t *testing.T) {
	for _, mode := range []struct {
		name     string
		remember session.RememberChoice
	}{
		{name: "ordinary-default", remember: session.BrowserSession},
		{name: "selected-browser", remember: session.BrowserSession},
		{name: "selected-persistent", remember: session.PersistentSession},
	} {
		t.Run(mode.name, func(t *testing.T) {
			testNativeUsernameSigninCaptchaIntegration(t, func(ctx context.Context, pool *database.Pool, config SigninConfig, request password.SigninRequest, user identity.UserID) {
				if mode.name == "ordinary-default" {
					service, err := NewSigninService(pool, config)
					if err != nil {
						t.Fatal("ordinary username composition", err)
					}
					before := signinCaptchaEffectCounts(t, ctx, pool)
					result, err := service.Signin(ctx, request)
					if err != nil || result.Validate() != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed {
						t.Fatal("default username signin unexpectedly required CAPTCHA", err)
					}
					usernameSigninCaptchaAssertOriginal(t, request, result)
					phoneSigninCaptchaAssertSession(t, ctx, service, request, result, user)
					signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
					want := before
					for i := range want {
						want[i]++
					}
					if signinCaptchaEffectCounts(t, ctx, pool) != want {
						t.Fatal("ordinary username signin changed its protected effect set")
					}
					return
				}

				captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
				config.Risk = admission
				var comparisons atomic.Int32
				config.Verifier.Now = func() time.Time {
					if verifications.Load() != 1 {
						t.Fatal("username password comparison preceded authenticated CAPTCHA admission")
					}
					comparisons.Add(1)
					return time.Now()
				}
				service, err := NewUsernameSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal("selected username CAPTCHA composition", err)
				}
				before := signinCaptchaEffectCounts(t, ctx, pool)
				ordinary, err := service.Signin(ctx, request)
				if err == nil {
					t.Fatal("selected username service admitted signin without CAPTCHA")
				}
				signinCaptchaAssertNoSecrets(t, ordinary)
				if signinCaptchaEffectCounts(t, ctx, pool) != before || verifications.Load() != 0 || comparisons.Load() != 0 {
					t.Fatal("ordinary selected username signin performed provider, password or durable work")
				}
				signinCaptchaAssertFlow(t, ctx, pool, request, "issued")

				token := []byte("synthetic-native-signin-captcha-response")
				defer clear(token)
				result, err := service.SigninWithCaptcha(ctx, request, token)
				if err != nil || result.Validate() != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed || verifications.Load() != 1 || comparisons.Load() == 0 || fallbackReads.Load() != 0 {
					t.Fatal("username CAPTCHA did not precede native password-cookie session commitment", err)
				}
				usernameSigninCaptchaAssertOriginal(t, request, result)
				phoneSigninCaptchaAssertSession(t, ctx, service, request, result, user)
				signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
				usernameSigninCaptchaAssertEvidence(t, ctx, pool, request, result)
				want := before
				want[0]++
				want[1]++
				want[2] += 2 // CAPTCHA issuance and the protected session each own one lifecycle effect.
				if signinCaptchaEffectCounts(t, ctx, pool) != want {
					t.Fatal("username CAPTCHA signin did not persist exactly one protected effect set")
				}

				committedVerifications, committedComparisons := verifications.Load(), comparisons.Load()
				duplicate, err := service.SigninWithCaptcha(ctx, request, token)
				if err == nil {
					t.Fatal("consumed username CAPTCHA browser was accepted twice")
				}
				signinCaptchaAssertNoSecrets(t, duplicate)
				signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
				if comparisons.Load() != committedComparisons || signinCaptchaEffectCounts(t, ctx, pool) != want {
					t.Fatal("username CAPTCHA retry repeated password comparison or authentication effects")
				}
				if calls := verifications.Load() - committedVerifications; calls < 0 || calls > 1 {
					t.Fatal("username CAPTCHA retry repeated the provider within one attempt")
				}
				usernameSigninCaptchaAssertEvidence(t, ctx, pool, request, result)

				committedVerifications, committedComparisons = verifications.Load(), comparisons.Load()
				restarted, err := NewUsernameSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal("restart username CAPTCHA owner", err)
				}
				history, err := restarted.RecoverSignin(ctx, password.SigninRecoveryRequest{
					Recovery: result.Recovery, Cookie: request.Cookie, Caller: request.Caller,
					Origin: request.Origin, Network: request.Network, Device: request.Device,
				})
				if err != nil || history.Validate() != nil || history.State != auth.SignInStateAuthenticated ||
					history.SessionID != result.SessionID || history.Recovery != result.Recovery ||
					!history.Issuance.Replayed || history.Issuance.CommitOutcome != identity.CommitOutcomeCommitted ||
					history.Issuance.Session != (session.Session{}) || history.Issuance.Token != (session.Token{}) ||
					history.CSRFToken != (session.CSRFToken{}) || history.Issuance.Cookie.Name != "" ||
					history.Issuance.Cookie.Value != "" {
					t.Fatal("username CAPTCHA recovery changed history or redisclosed credentials", err)
				}
				if verifications.Load() != committedVerifications || comparisons.Load() != committedComparisons ||
					signinCaptchaEffectCounts(t, ctx, pool) != want {
					t.Fatal("username CAPTCHA recovery repeated authentication work")
				}
			}, mode.remember)
		})
	}
}

func testNativeUsernameSigninCaptchaIntegration(t *testing.T, consume func(context.Context, *database.Pool, SigninConfig, password.SigninRequest, identity.UserID), choice session.RememberChoice) {
	t.Helper()
	testNativeSigninPhaseIntegration(t, "username signup", func(t *testing.T, ctx context.Context, pool *database.Pool, signup *SignupService, config SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		for index, source := range []migrations.Source{
			kernel.UsernameRegistrationMigrationSource{Base: kernel.EmailVerificationMigrationSource{Base: kernel.IdentifierNormalizationMigrationSource{Base: kernel.MigrationSource{}, Version: 27}, Version: 28}, Version: 29},
			mfapg.UsernameSignupMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2},
			UsernameSigninMigrationSource{Base: MigrationSource{}, Version: 9},
			sessionpg.UsernameSigninMigrationSource{Schema: config.Session.Schema, Version: 9, Predecessor: sessionpg.UsernameSigninAfterPassword},
		} {
			history, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, migration := range history {
				if index == 0 && migration.Version() >= 27 || index == 1 && migration.Version() == 2 || index >= 2 && migration.Version() >= 9 {
					if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
						t.Fatal("existing username fixture history", err)
					}
				}
			}
		}
		registration := fresh("username-captcha-owner@example.test", 'C')
		registered, err := signup.Signup(ctx, registration)
		if err != nil || registered.Outcome != identity.CommitOutcomeCommitted || !registered.VerificationRequired {
			t.Fatal("username CAPTCHA genuine registration", err)
		}
		query, _, err := registered.Recovery.Bindings()
		if err != nil || query.OperationID != "identity.username.signup" {
			t.Fatal("username CAPTCHA registration lost its original operation", err)
		}
		testPublicSignupVerificationOrigin(t, ctx, signup, config, registration, query.CommandID, keys)
		var user string
		if err := pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.identifiers WHERE tenant_id=$1 AND kind='username' AND canonical_value='strasse' AND display_value='Straße'`, string(registration.TenantID)).Scan(&user); err != nil {
			t.Fatal("genuine username owner was not retained", err)
		}
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: config.AuthorizationNamespace, Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
		_, signin := publicSigninFixture(t, pool, config.Repository.HashPolicy, config.Screening.Primitive, config.Screening.DummyHash, config.Session, profile)
		signin.Username = config.Username
		request, _, _, _ := nativeSigninFlow(t)
		request.TenantID, request.Caller.Request.Tenant = registration.TenantID, registration.Caller.Request.Tenant
		request.Caller.Request.Action, request.Caller.Request.Resource.ID = "identity.username.signin", "identity.username.signin"
		request.Identifier, request.Password, request.Device = "STRASSE", registration.Password, "username-captcha-browser"
		request.Remember, err = session.ResolveRememberPolicy(choice, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		request.PreAuthID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		binding := session.PreAuthBinding{ID: request.PreAuthID, Intent: session.PreAuthIntent{TenantID: request.TenantID, Action: "identity.username.signin", Origin: request.Origin, CallbackURL: request.CallbackURL, Nonce: [32]byte{153}, Remember: request.Remember, PolicyID: signin.PolicyID, PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		token, err := session.ParseToken(request.Cookie.Token())
		if err != nil {
			t.Fatal(err)
		}
		digest, err := token.PreAuthDigest(signin.FlowKeys[0], binding)
		if err != nil {
			t.Fatal(err)
		}
		flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, signin.Session, flow); err != nil {
			t.Fatal("original username CAPTCHA browser", err)
		}
		consume(ctx, pool, signin, request, identity.UserID(user))
	})
}

func usernameSigninCaptchaAssertOriginal(t *testing.T, request password.SigninRequest, result password.SigninResult) {
	t.Helper()
	query, _, err := result.Recovery.Bindings()
	if err != nil || query.OperationID != "identity.username.signin" {
		t.Fatal("username CAPTCHA recovery lost its original operation", err)
	}
	spec, err := result.Issuance.Session.Bindings()
	if err != nil || spec.Remember != request.Remember {
		t.Fatal("username CAPTCHA session lost original remember choice", err)
	}
}

func usernameSigninCaptchaAssertEvidence(t *testing.T, ctx context.Context, pool *database.Pool, request password.SigninRequest, result password.SigninResult) {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.Issuance.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var evidence, winners, aliases int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.username.signin' AND state='finalized' AND terminal_at>=reserved_at AND terminal_at<expires_at),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_winners WHERE tenant_id=$1),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_aliases WHERE tenant_id=$1)`, string(request.TenantID), string(request.PreAuthID), command).Scan(&evidence, &winners, &aliases); err != nil || evidence != 1 || winners != 1 || aliases != 1 {
		t.Fatal("username CAPTCHA did not retain one finalized original consuming command", err)
	}
}
