//go:build integration

package passwordpostgres

import (
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const signinPolicyEffectCounts = `SELECT
(SELECT count(*) FROM signin_sessions.sessions),
(SELECT count(*) FROM identity_password.signin_records),
(SELECT count(*) FROM public.identity_outbox_bindings)`

type signinPolicyTransactionProbe struct {
	t      *testing.T
	before [3]int64
	calls  int
	denyAt int
	first  PasswordSigninPolicyWork
	expire time.Time
}

func (p *signinPolicyTransactionProbe) CheckPasswordSignin(ctx context.Context, w PasswordSigninPolicyWork, tenant identity.TenantID, user identity.UserID) error {
	p.calls++
	if p.calls == 1 {
		p.first = w
	} else if p.calls == 2 {
		if _, err := p.first.DatabaseTime(ctx); err == nil {
			p.t.Fatal("apply policy handle remained usable in a later callback")
		}
	}
	if tenant != signinTestTenant || user != signinTestUser || string(user) == signinTestActor {
		p.t.Fatal("policy received caller identity instead of selected password owner")
	}
	if intent := w.Intent(); intent != (PasswordSigninPolicyIntent{Stage: PasswordSigninPolicySingleFactor}) {
		p.t.Fatal("single-factor policy received unrelated factor intent")
	}
	if _, writable := w.(interface {
		Exec(context.Context, string, ...any) (int64, error)
	}); writable {
		p.t.Fatal("policy received writable transaction authority")
	}
	if now, err := w.DatabaseTime(ctx); err != nil || now.IsZero() {
		p.t.Fatal("policy cannot observe primary time", err)
	}
	rows, err := w.Query(ctx, signinPolicyEffectCounts)
	if err != nil {
		return err
	}
	var counts [3]int64
	valid := rows.Next() && rows.Scan(&counts[0], &counts[1], &counts[2]) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !valid {
		p.t.Fatal("policy effect observation failed")
	}
	wanted := p.before
	if p.calls == 2 {
		for i := range wanted {
			wanted[i]++
		}
	}
	if counts != wanted {
		p.t.Fatalf("policy call %d observed effects %v, want %v", p.calls, counts, wanted)
	}
	if p.calls == p.denyAt {
		return identity.ForbiddenError{}
	}
	if p.calls == 2 && !p.expire.IsZero() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(p.expire.Add(10 * time.Millisecond))):
		}
	}
	return nil
}

func TestPasswordSigninPolicyTransactionIntegration(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "password signin policy", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
		_, config := publicSigninFixture(t, pool, signup.Repository.HashPolicy, signup.Screening.Primitive, signup.Screening.DummyHash, signup.Session, profile)
		var typedNil *signinPolicyTransactionProbe
		invalid := config
		invalid.SigninPolicy = typedNil
		if service, err := NewSigninService(pool, invalid); err == nil || service != nil {
			t.Fatal("valid composition admitted typed-nil policy")
		}
		for _, mode := range []string{"apply-denial", "commit-denial", "final-policy-crosses-expiry", "allow", "omitted"} {
			t.Run(mode, func(t *testing.T) {
				selected := config
				probe := &signinPolicyTransactionProbe{t: t}
				if err := pool.Raw().QueryRow(ctx, signinPolicyEffectCounts).Scan(&probe.before[0], &probe.before[1], &probe.before[2]); err != nil {
					t.Fatal(err)
				}
				if mode != "omitted" {
					selected.SigninPolicy = probe
				}
				if mode == "apply-denial" {
					probe.denyAt = 1
				} else if mode == "commit-denial" {
					probe.denyAt = 2
				}
				service, err := NewSigninService(pool, selected)
				if err != nil {
					t.Fatal(err)
				}
				request, _, _, _ := nativeSigninFlow(t)
				request.TenantID, request.Caller.Request.Tenant, request.Caller.Request.Subject.ID = signinTestTenant, signinTestTenant, signinTestActor
				request.Device = "synthetic-device"
				request.PreAuthID, _ = identity.NewPreAuthTransactionID()
				now := time.Now().UTC().Truncate(time.Microsecond)
				issued := now
				expires := now.Add(5 * time.Minute)
				if mode == "final-policy-crosses-expiry" {
					expires = now.Add(900 * time.Millisecond)
					issued = expires.Add(-5 * time.Minute)
					probe.expire = expires
				}
				binding := session.PreAuthBinding{ID: request.PreAuthID, Intent: session.PreAuthIntent{TenantID: request.TenantID, Action: "identity.password.signin", Origin: request.Origin, CallbackURL: request.CallbackURL, Nonce: [32]byte{2}, Remember: request.Remember, PolicyID: config.PolicyID, PolicyVersion: 3}, IssuedAt: issued, ExpiresAt: expires}
				token, _ := session.ParseToken(request.Cookie.Token())
				digest, _ := token.PreAuthDigest(config.FlowKeys[0], binding)
				flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
				if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, config.Session, flow) != nil {
					t.Fatal("original signin flow fixture", err)
				}
				result, err := service.Signin(ctx, request)
				wanted := probe.before
				mustDeny := probe.denyAt != 0 || !probe.expire.IsZero()
				if mustDeny {
					// A post-credential policy denial returns the wrong-password result.
					if err != nil || result.State != auth.SignInStateRejected || result.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
						t.Fatal("denied policy delivered authentication or was distinguishable", err)
					}
					checks := probe.denyAt
					if !probe.expire.IsZero() {
						checks = 2
					}
					if probe.calls != checks {
						t.Fatalf("policy calls %d, want %d", probe.calls, checks)
					}
				} else {
					if err != nil || result.State != auth.SignInStateAuthenticated || result.Validate() != nil {
						t.Fatal("admitted password signin failed", err)
					}
					for i := range wanted {
						wanted[i]++
					}
					if mode == "allow" && probe.calls != 2 {
						t.Fatal("policy did not run before effects and after outbox")
					}
				}
				var actual [3]int64
				if err := pool.Raw().QueryRow(ctx, signinPolicyEffectCounts).Scan(&actual[0], &actual[1], &actual[2]); err != nil || actual != wanted {
					t.Fatalf("persisted effects %v, want %v: %v", actual, wanted, err)
				}
				var state string
				if err := pool.Raw().QueryRow(ctx, `SELECT state FROM signin_sessions.preauth_transactions WHERE flow_id=$1`, string(request.PreAuthID)).Scan(&state); err != nil || mustDeny && state != "issued" {
					t.Fatal("denial consumed original browser flow", err)
				}
			})
		}
	})
}

var _ PasswordSigninPolicy = (*signinPolicyTransactionProbe)(nil)
var _ PasswordSigninPolicyWork = passwordSigninPolicyWork{}
