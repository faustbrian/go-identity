//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	phone "github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/faustbrian/go-identity/username"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

func TestPasswordSigninLastLoginMethodIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "password signin last login method", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
		legacy, config := publicSigninFixture(t, pool, signup.Repository.HashPolicy, signup.Screening.Primitive, signup.Screening.DummyHash, signup.Session, profile)
		policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
			Namespace: "password-display", NoticeVersion: "notice-v1", Retention: 72 * time.Hour,
			Methods: []session.LoginMethodID{"password", "passkey"},
		})
		if err != nil {
			t.Fatal(err)
		}
		testPasswordLastLoginMethodSelection(t, pool, config, policy)

		signin := func(t *testing.T, service *SigninService, mode string) password.SigninResult {
			t.Helper()
			request := passwordLastLoginMethodRequest(t, ctx, pool, config)
			switch mode {
			case "wrong-password":
				request.Password, err = primitive.NewSecret([]byte("synthetic-wrong-password"))
				if err != nil {
					t.Fatal("wrong-password fixture")
				}
				t.Cleanup(request.Password.Destroy)
			case "foreign-origin":
				request.Origin = "https://foreign.test"
			}
			result, signinErr := service.Signin(ctx, request)
			if mode == "wrong-password" || mode == "foreign-origin" {
				if result.State == auth.SignInStateAuthenticated || result.Issuance.CommitOutcome == identity.CommitOutcomeCommitted || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
					t.Fatal("denied signin returned authentication", signinErr)
				}
				if mode == "wrong-password" && (signinErr != nil || result.Validate() != nil) {
					t.Fatal("wrong password lost neutral denial", signinErr)
				}
				if mode == "foreign-origin" && signinErr == nil {
					t.Fatal("foreign original custody was not rejected")
				}
				return result
			}
			if signinErr != nil || result.Validate() != nil || result.State != auth.SignInStateAuthenticated || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || result.Issuance.Replayed {
				t.Fatal("native password signin failed", signinErr)
			}
			return result
		}

		// Existing consumers must not require the optional tracking history.
		t.Run("legacy without optional migration", func(t *testing.T) { signin(t, legacy, "ordinary") })
		history, err := (sessionpg.LastLoginMethodMigrationSource{Schema: config.Session.Schema, Version: 3500, ValidationVersion: 3501}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("optional observation history", err)
			}
		}
		tracked, err := NewSigninServiceWithLastLoginMethod(pool, config, policy)
		if err != nil {
			t.Fatal("tracked native composition", err)
		}
		read := func(t *testing.T) (session.LastLoginMethodObservation, bool) {
			t.Helper()
			var method, observedAt, expiresAt string
			err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,''),COALESCE(observed_at,''),COALESCE(expires_at,'') FROM signin_sessions.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace='password-display' AND notice_version='notice-v1'`, signinTestTenant, signinTestUser).Scan(&method, &observedAt, &expiresAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return session.LastLoginMethodObservation{}, false
			}
			if err != nil {
				t.Fatal("native observation read", err)
			}
			if method == "" {
				if observedAt != "" || expiresAt != "" {
					t.Fatal("partially stored observation")
				}
				return session.LastLoginMethodObservation{}, true
			}
			observed, observedErr := time.Parse(time.RFC3339Nano, observedAt)
			expires, expiresErr := time.Parse(time.RFC3339Nano, expiresAt)
			if observedErr != nil || expiresErr != nil {
				t.Fatal("invalid stored observation")
			}
			return session.LastLoginMethodObservation{Namespace: "password-display", NoticeVersion: "notice-v1", Method: session.LoginMethodID(method), AuthenticatedAt: observed, ExpiresAt: expires}, true
		}
		t.Run("tracking does not grant consent", func(t *testing.T) {
			signin(t, tracked, "ordinary")
			if observation, consent := read(t); consent || observation != (session.LastLoginMethodObservation{}) {
				t.Fatal("signin fabricated consent or observation")
			}
		})
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO signin_sessions.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at) VALUES($1,$2,'password-display','notice-v1',$3)`, signinTestTenant, signinTestUser, time.Now().Add(-time.Minute).UTC().Format("2006-01-02T15:04:05.000000000Z")); err != nil {
			t.Fatal("existing consent fixture", err)
		}
		t.Run("legacy does not select tracking", func(t *testing.T) {
			signin(t, legacy, "ordinary")
			if observation, consent := read(t); !consent || observation != (session.LastLoginMethodObservation{}) {
				t.Fatal("legacy signin selected observation")
			}
		})
		for _, mode := range []string{"ordinary", "wrong-password", "foreign-origin", "rehash"} {
			t.Run(mode, func(t *testing.T) {
				before, _ := read(t)
				service := tracked
				if mode == "rehash" {
					parameters := config.Repository.HashPolicy.Argon2idParameters()
					parameters.Time++
					strong, err := primitive.NewPolicy(primitive.PolicyConfig{Algorithm: primitive.Argon2id, Argon2id: parameters, Limits: config.Repository.HashPolicy.Limits()})
					if err != nil {
						t.Fatal(err)
					}
					crypto, err := primitive.New(strong)
					if err != nil {
						t.Fatal(err)
					}
					dummy, err := crypto.Hash(ctx, []byte("synthetic-upgrade-dummy"))
					if err != nil {
						t.Fatal("upgrade dummy fixture")
					}
					selected := config
					selected.Repository.HashPolicy = strong
					selected.Verifier.Primitive, selected.Verifier.DummyHash = crypto, dummy
					service, err = NewSigninServiceWithLastLoginMethod(pool, selected, policy)
					if err != nil {
						t.Fatal("tracked upgrade composition", err)
					}
				}
				result := signin(t, service, mode)
				after, consent := read(t)
				if !consent {
					t.Fatal("signin lost existing consent")
				}
				if mode == "wrong-password" || mode == "foreign-origin" {
					if after != before {
						t.Fatal("denied signin changed observation")
					}
					return
				}
				spec, err := result.Issuance.Session.Bindings()
				if err != nil || after.Method != "password" || !after.AuthenticatedAt.Equal(spec.Authentication.Proof.IssuedAt) || !after.ExpiresAt.Equal(after.AuthenticatedAt.Add(72*time.Hour)) {
					t.Fatal("committed signin lost original observation")
				}
				if mode == "rehash" {
					var referenceVersion, materialVersion uint64
					if err := pool.Raw().QueryRow(ctx, `SELECT r.version,m.version FROM identity.credential_references r JOIN identity_password.credentials m USING(tenant_id,user_id,credential_id) WHERE r.tenant_id=$1 AND r.user_id=$2`, signinTestTenant, signinTestUser).Scan(&referenceVersion, &materialVersion); err != nil || referenceVersion != 8 || materialVersion != 8 || spec.Authentication.CredentialVersion != 8 {
						t.Fatal("tracked rehash lost atomic credential successor", err)
					}
				}
			})
		}
	})
}

func testPasswordLastLoginMethodSelection(t *testing.T, pool *database.Pool, config SigninConfig, policy session.LastLoginMethodPolicy) {
	t.Helper()
	otherMethod, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: "password-display", NoticeVersion: "notice-v1", Retention: time.Hour, Methods: []session.LoginMethodID{"passkey"}})
	if err != nil {
		t.Fatal(err)
	}
	name, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	number, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"missing-pool", "zero-policy", "unselected-password", "username", "phone", "bearer", "invalid-shared-config", "sub-microsecond-proof-ttl", "typed-nil-policy"} {
		t.Run(mode, func(t *testing.T) {
			selected, selectedPool, selectedPolicy := config, pool, policy
			switch mode {
			case "missing-pool":
				selectedPool = nil
			case "zero-policy":
				selectedPolicy = session.LastLoginMethodPolicy{}
			case "unselected-password":
				selectedPolicy = otherMethod
			case "username":
				selected.Username = name
			case "phone":
				selected.Phone = number
			case "bearer":
				selected.Transport, selected.CSRFKey, selected.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
			case "invalid-shared-config":
				selected.ProofTTL = 0
			case "sub-microsecond-proof-ttl":
				// It would stamp a proof expiry PostgreSQL cannot store.
				selected.ProofTTL = 45*time.Second + time.Nanosecond
			case "typed-nil-policy":
				var nilPolicy *signinPolicyProbe
				selected.SigninPolicy = nilPolicy
			}
			if service, err := NewSigninServiceWithLastLoginMethod(selectedPool, selected, selectedPolicy); service != nil || !errors.Is(err, password.ErrPasswordWork) {
				t.Fatal("unsupported tracking composition accepted", err)
			}
		})
	}
}

func passwordLastLoginMethodRequest(t *testing.T, ctx context.Context, pool *database.Pool, config SigninConfig) password.SigninRequest {
	t.Helper()
	request, _, _, _ := nativeSigninFlow(t)
	request.TenantID, request.Caller.Request.Tenant, request.Caller.Request.Subject.ID = signinTestTenant, signinTestTenant, signinTestActor
	request.Device = "synthetic-device"
	request.PreAuthID, _ = identity.NewPreAuthTransactionID()
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := session.PreAuthBinding{ID: request.PreAuthID, Intent: session.PreAuthIntent{TenantID: request.TenantID, Action: "identity.password.signin", Origin: request.Origin, CallbackURL: request.CallbackURL, Nonce: [32]byte{2}, Remember: request.Remember, PolicyID: config.PolicyID, PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	token, _ := session.ParseToken(request.Cookie.Token())
	digest, _ := token.PreAuthDigest(config.FlowKeys[0], binding)
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, config.Session, flow) != nil {
		t.Fatal("original signin flow fixture", err)
	}
	return request
}
