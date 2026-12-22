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
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestNativePhoneSigninCaptchaActivationIntegration(t *testing.T) {
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		t.Run(map[session.RememberChoice]string{session.BrowserSession: "browser", session.PersistentSession: "persistent"}[choice], func(t *testing.T) {
			testNativePhoneSigninCaptchaIntegration(t, choice, func(ctx context.Context, pool *database.Pool, config SigninConfig, request password.SigninRequest, user identity.UserID) {
				captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
				config.Risk = admission
				var comparisons, clockReads atomic.Int32
				issuerClock := captcha.Issuer.Clock
				captcha.Issuer.Clock = func() time.Time { clockReads.Add(1); return issuerClock() }
				config.Verifier.Now = func() time.Time {
					if verifications.Load() != 1 {
						t.Fatal("phone password comparison preceded authenticated CAPTCHA admission")
					}
					comparisons.Add(1)
					return time.Now()
				}
				service, err := NewPhoneSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal("selected native phone CAPTCHA composition", err)
				}
				before := signinCaptchaEffectCounts(t, ctx, pool)
				ordinary, err := service.Signin(ctx, request)
				if err == nil {
					t.Fatal("selected phone service admitted signin without CAPTCHA")
				}
				signinCaptchaAssertNoSecrets(t, ordinary)
				if signinCaptchaEffectCounts(t, ctx, pool) != before || verifications.Load() != 0 || comparisons.Load() != 0 {
					t.Fatal("ordinary selected phone signin performed provider, password or durable work")
				}
				token := []byte("synthetic-native-signin-captcha-response")
				defer clear(token)
				result, err := service.SigninWithCaptcha(ctx, request, token)
				if err != nil || result.Validate() != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed || verifications.Load() != 1 || comparisons.Load() == 0 || fallbackReads.Load() != 0 {
					t.Fatal("phone CAPTCHA did not precede native password-cookie session commitment", err)
				}
				signinCaptchaAssertFlow(t, ctx, pool, request, "consumed")
				phoneSigninCaptchaAssertSession(t, ctx, service, request, result, user)
				phoneSigninCaptchaAssertEvidence(t, ctx, pool, request, result, "finalized")
				want := before
				want[0]++
				want[1]++
				want[2] += 2 // CAPTCHA issuance and the protected session each own one lifecycle effect.
				if signinCaptchaEffectCounts(t, ctx, pool) != want {
					t.Fatal("phone CAPTCHA signin did not persist exactly one protected effect set")
				}
				committedVerifications, committedComparisons := verifications.Load(), comparisons.Load()
				duplicate, err := service.SigninWithCaptcha(ctx, request, token)
				if err == nil {
					t.Fatal("consumed phone CAPTCHA browser was accepted twice")
				}
				signinCaptchaAssertNoSecrets(t, duplicate)
				if comparisons.Load() != committedComparisons || signinCaptchaEffectCounts(t, ctx, pool) != want {
					t.Fatal("phone CAPTCHA replay repeated password comparison or authentication effects")
				}
				if calls := verifications.Load() - committedVerifications; calls < 0 || calls > 1 {
					t.Fatal("phone CAPTCHA replay retried the provider within one attempt")
				}
				phoneSigninCaptchaAssertEvidence(t, ctx, pool, request, result, "finalized")
				recoveryVerifications, recoveryComparisons, recoveryClockReads := verifications.Load(), comparisons.Load(), clockReads.Load()
				restarted, err := NewPhoneSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal(err)
				}
				history, err := restarted.RecoverSignin(ctx, password.SigninRecoveryRequest{Recovery: result.Recovery, Cookie: request.Cookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device})
				if err != nil || history.Validate() != nil || history.State != auth.SignInStateAuthenticated || history.SessionID != result.SessionID || history.Recovery != result.Recovery || !history.Issuance.Replayed || history.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || history.Issuance.Session != (session.Session{}) || history.Issuance.Token != (session.Token{}) || history.CSRFToken != (session.CSRFToken{}) || history.Issuance.Cookie.Name != "" {
					t.Fatal("phone CAPTCHA restart recovery changed history or redelivered credentials", err)
				}
				if verifications.Load() != recoveryVerifications || comparisons.Load() != recoveryComparisons || clockReads.Load() != recoveryClockReads || signinCaptchaEffectCounts(t, ctx, pool) != want {
					t.Fatal("phone CAPTCHA recovery repeated provider, password or durable work")
				}
			})
		})
	}
}

func TestNativePhoneSigninCaptchaDenialIntegration(t *testing.T) {
	for _, mode := range []string{"missing-token", "provider-unavailable", "foreign-action", "foreign-flow", "wrong-password-and-replay", "commit-denial"} {
		t.Run(mode, func(t *testing.T) {
			testNativePhoneSigninCaptchaIntegration(t, session.BrowserSession, func(ctx context.Context, pool *database.Pool, config SigninConfig, request password.SigninRequest, user identity.UserID) {
				captcha, admission, verifications, fallbackReads := signinCaptchaRiskOwnerFixture(t, ctx, pool, request)
				config.Risk = admission
				before := signinCaptchaEffectCounts(t, ctx, pool)
				probe := &phoneSigninCaptchaCommitDenial{t: t, tenant: request.TenantID, user: user, before: before}
				if mode == "commit-denial" {
					config.SigninPolicy = probe
				}
				verify := captcha.Issuer.Verify
				captcha.Issuer.Verify = func(call context.Context, input risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
					facts, err := verify(call, input)
					switch mode {
					case "provider-unavailable":
						return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
					case "foreign-action":
						facts.Action.Value = "signup"
					case "foreign-flow":
						other, bindErr := facts.Flow.Bindings()
						if bindErr != nil {
							t.Fatal(bindErr)
						}
						other.PreAuthTransaction = "other"
						facts.Flow, bindErr = risk.NewFlowContext(other)
						if bindErr != nil {
							t.Fatal(bindErr)
						}
					}
					return facts, err
				}
				var comparisons atomic.Int32
				config.Verifier.Now = func() time.Time {
					comparisons.Add(1)
					if verifications.Load() != 1 || mode != "wrong-password-and-replay" && mode != "commit-denial" {
						t.Fatal("rejected phone CAPTCHA reached password comparison")
					}
					return time.Now()
				}
				service, err := NewPhoneSigninServiceWithCaptcha(pool, config, captcha)
				if err != nil {
					t.Fatal("selected phone CAPTCHA denial composition", err)
				}
				attempt := request
				if mode == "wrong-password-and-replay" {
					attempt.Password, err = primitive.NewSecret([]byte("synthetic-wrong-password"))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(attempt.Password.Destroy)
				}
				token := []byte("synthetic-native-signin-captcha-response")
				defer clear(token)
				if mode == "missing-token" {
					token = nil
				}
				result, err := service.SigninWithCaptcha(ctx, attempt, token)
				if mode == "wrong-password-and-replay" || mode == "commit-denial" {
					// A post-credential final denial returns the wrong-password result.
					if err != nil || result.Validate() != nil || result.State != auth.SignInStateRejected || comparisons.Load() == 0 {
						t.Fatal("phone wrong password or final denial lost its neutral rejection after genuine CAPTCHA", mode, err)
					}
				} else if err == nil {
					t.Fatal("rejected phone CAPTCHA or final policy was admitted")
				}
				signinCaptchaAssertNoSecrets(t, result)
				signinCaptchaAssertFlow(t, ctx, pool, request, "issued")
				after := signinCaptchaEffectCounts(t, ctx, pool)
				if after[0] != before[0] || after[1] != before[1] || fallbackReads.Load() != 0 {
					t.Fatal("denied phone CAPTCHA retained session or password authentication effects")
				}
				if mode == "missing-token" {
					if verifications.Load() != 0 || comparisons.Load() != 0 || after != before {
						t.Fatal("missing phone CAPTCHA reached provider, password or durable work")
					}
				} else if verifications.Load() != 1 {
					t.Fatal("phone CAPTCHA denial retried or skipped selected verification")
				}
				if mode == "wrong-password-and-replay" {
					priorComparisons := comparisons.Load()
					replay, err := service.SigninWithCaptcha(ctx, request, token)
					if err == nil {
						t.Fatal("phone provider token admitted a second consuming attempt")
					}
					signinCaptchaAssertNoSecrets(t, replay)
					if comparisons.Load() != priorComparisons || verifications.Load() != 2 || signinCaptchaEffectCounts(t, ctx, pool) != after {
						t.Fatal("phone token replay repeated password comparison or protected effects")
					}
					phoneSigninCaptchaAssertOwnership(t, ctx, pool, request)
				}
				if mode == "commit-denial" {
					if probe.calls != 2 || result.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || after[2] != before[2]+1 {
						t.Fatal("phone final denial did not roll back protected effects")
					}
					phoneSigninCaptchaAssertEvidence(t, ctx, pool, request, result, "released")
				}
			})
		})
	}
}

func testNativePhoneSigninCaptchaIntegration(t *testing.T, choice session.RememberChoice, consume func(context.Context, *database.Pool, SigninConfig, password.SigninRequest, identity.UserID)) {
	t.Helper()
	testNativeSigninPhaseIntegration(t, "phone password signin CAPTCHA", func(t *testing.T, ctx context.Context, pool *database.Pool, signup *SignupService, config SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		testNativePhoneEnrollment(t, ctx, pool, signup, config, keys, fresh, session.CredentialCookie, "normal", func(config SigninConfig, policy *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
			for _, source := range []migrations.Source{
				PhonePasswordSigninMigrationSource{Base: MigrationSource{}, Version: 90},
				sessionpg.PhonePasswordSigninMigrationSource{Schema: config.Session.Schema, Version: 90, Predecessor: sessionpg.UsernameSigninAfterPassword},
			} {
				history, err := source.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, migration := range history {
					if migration.Version() >= 90 {
						if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
							t.Fatal("populated phone password signin history", err)
						}
					}
				}
			}
			config.Phone, config.Transport = policy, password.CookieSignin
			request, _, _, _ := nativeSigninFlow(t)
			request.TenantID, request.Caller.Request.Tenant = registration.TenantID, registration.Caller.Request.Tenant
			request.Caller.Request.Action, request.Caller.Request.Resource.ID = "identity.phone.password-signin", "identity.phone.password-signin"
			request.Identifier, request.Password, request.Device = "+12025550123", registration.Password, "phone-captcha-browser"
			var err error
			request.Remember, err = session.ResolveRememberPolicy(choice, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			request.PreAuthID, err = identity.NewPreAuthTransactionID()
			if err != nil {
				t.Fatal(err)
			}
			number, err := policy.Canonicalize(ctx, string(request.Identifier))
			if err != nil {
				t.Fatal(err)
			}
			commitment, err := phone.PasswordSigninIdentifierBinding(number, request.TenantID, config.IdentifierKey)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Microsecond)
			binding := session.PreAuthBinding{ID: request.PreAuthID, Intent: session.PreAuthIntent{TenantID: request.TenantID, Action: "identity.phone.password-signin", Origin: request.Origin, CallbackURL: request.CallbackURL, Nonce: [32]byte{148}, Remember: request.Remember, PolicyID: config.PolicyID, PolicyVersion: 3, IdentifierBinding: commitment}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
			token, err := session.ParseToken(request.Cookie.Token())
			if err != nil {
				t.Fatal(err)
			}
			digest, err := token.PreAuthDigest(config.FlowKeys[0], binding)
			if err != nil {
				t.Fatal(err)
			}
			flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
			if err != nil {
				t.Fatal(err)
			}
			if err := sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, config.Session, flow); err != nil {
				t.Fatal("original identifier-bound phone password browser", err)
			}
			consume(ctx, pool, config, request, user)
		})
	})
}

func phoneSigninCaptchaAssertSession(t *testing.T, ctx context.Context, service *SigninService, request password.SigninRequest, result password.SigninResult, user identity.UserID) {
	t.Helper()
	spec, err := result.Issuance.Session.Bindings()
	if err != nil || spec.TenantID != request.TenantID || spec.UserID != user || spec.SessionID != result.SessionID || spec.Remember != request.Remember || spec.Authentication.Proof.Method != "password" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || result.Issuance.Cookie.Name == "" {
		t.Fatal("phone CAPTCHA session lost selected owner, remember policy or cookie transport", err)
	}
	wire, err := result.Issuance.Token.Reveal()
	if err != nil || wire == "" {
		t.Fatal("phone CAPTCHA withheld committed original token", err)
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(service.c.Issuance.LookupKey, string(request.TenantID))
	if err != nil || digest != spec.Lookup {
		t.Fatal("phone CAPTCHA token did not select its committed session", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := sessionpg.NewSessionService(service.pool, sessionpg.SessionServiceConfig{Repository: service.c.Session, Profile: service.c.Profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: service.c.Profile.Audience, Clock: service.c.Issuance.Clock, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{service.c.Issuance.LookupKey}}})
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.Get(ctx, session.GetRequest{TenantID: request.TenantID, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("phone CAPTCHA cookie session is unusable", err)
	}
	if _, err := result.Issuance.Token.Reveal(); err == nil {
		t.Fatal("phone CAPTCHA original token was delivered twice")
	}
	if _, err := result.CSRFToken.Reveal(); err != nil {
		t.Fatal("phone CAPTCHA cookie session withheld its synchronizer", err)
	}
}

func phoneSigninCaptchaAssertEvidence(t *testing.T, ctx context.Context, pool *database.Pool, request password.SigninRequest, result password.SigninResult, state string) {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.Issuance.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var matches int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2 AND consumer_command_id=$3 AND consumer_purpose='identity.phone.password-signin' AND state=$4 AND terminal_at>=reserved_at AND terminal_at<expires_at`, string(request.TenantID), string(request.PreAuthID), command, state).Scan(&matches); err != nil || matches != 1 {
		t.Fatal("phone CAPTCHA did not retain its exact consuming command and terminal state", err)
	}
	phoneSigninCaptchaAssertOwnership(t, ctx, pool, request)
}

func phoneSigninCaptchaAssertOwnership(t *testing.T, ctx context.Context, pool *database.Pool, request password.SigninRequest) {
	t.Helper()
	var evidence, winners, aliases int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM signup_captcha_risk.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_winners WHERE tenant_id=$1),
 (SELECT count(*) FROM signup_captcha_risk.captcha_replay_aliases WHERE tenant_id=$1)`, string(request.TenantID), string(request.PreAuthID)).Scan(&evidence, &winners, &aliases); err != nil || evidence != 1 || winners != 1 || aliases != 1 {
		t.Fatal("phone CAPTCHA changed or duplicated original native token ownership", err)
	}
}

type phoneSigninCaptchaCommitDenial struct {
	t      *testing.T
	tenant identity.TenantID
	user   identity.UserID
	before [3]int64
	calls  int
}

func (p *phoneSigninCaptchaCommitDenial) CheckPasswordSignin(ctx context.Context, work PasswordSigninPolicyWork, tenant identity.TenantID, user identity.UserID) error {
	p.calls++
	if tenant != p.tenant || user != p.user || work.Intent() != (PasswordSigninPolicyIntent{Stage: PasswordSigninPolicySingleFactor}) {
		p.t.Fatal("phone CAPTCHA policy lost the genuinely enrolled password owner")
	}
	rows, err := work.Query(ctx, signinPolicyEffectCounts)
	if err != nil {
		return err
	}
	var actual [3]int64
	valid := rows.Next() && rows.Scan(&actual[0], &actual[1], &actual[2]) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	want := p.before
	want[2]++ // CAPTCHA issuance commits before the protected password transaction.
	if p.calls == 2 {
		for i := range want {
			want[i]++
		}
	}
	if !valid || actual != want {
		p.t.Fatal("phone CAPTCHA policy could not observe the protected transaction effects")
	}
	if p.calls == 2 {
		return identity.ForbiddenError{}
	}
	return nil
}
