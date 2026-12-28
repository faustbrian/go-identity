//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// A breached password at signup is a definite refusal journaled by the
// kernel's generation refusal: NotCommitted with FeatureFailurePasswordBreached
// and a denied audit, no account, verification grant or delivery, and the
// same typed refusal on a same-key replay and on recovery, without screening
// again. A clean signup on the same service still commits.
func TestNativeSignupBreachedPasswordIsJournaledRefusal(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "breached signup refusal", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, c SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
			t.Fatal("resolve issuance privacy", err)
		}
		var screens atomic.Int32
		var breached atomic.Bool
		breached.Store(true)
		policy := c.Screening.Policy
		c.Screening.Collect = func(ctx context.Context, scope risk.Context, _ primitive.Secret) ([]risk.Signal, error) {
			screens.Add(1)
			observation := risk.PasswordObservation{ObservedAt: scope.Now, CheckedAt: scope.Now, ValidUntil: scope.Now.Add(time.Hour)}
			if breached.Load() {
				observation.BreachCount = 7
			}
			fact, err := policy.PasswordSignal(ctx, scope, observation)
			return []risk.Signal{fact}, err
		}
		service, err := NewSignupService(pool, c, keys)
		if err != nil {
			t.Fatal("breach signup composition", err)
		}
		refused := func(err error) bool {
			var typed kernel.TypedFeatureFailureError
			return errors.Is(err, password.ErrPasswordBreached) && errors.As(err, &typed) && typed.Code == kernel.FeatureFailurePasswordBreached
		}
		counts := func() (users, audits int) {
			t.Helper()
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users), (SELECT count(*) FROM audit.records WHERE action='identity.password.signup')`).Scan(&users, &audits); err != nil {
				t.Fatal(err)
			}
			return users, audits
		}
		usersBefore, auditsBefore := counts()
		r := fresh("breached-signup@example.test", 'Q')
		result, err := service.Signup(ctx, r)
		if !refused(err) || result.Outcome != identity.CommitOutcomeNotCommitted || result.VerificationRequired || result.SubjectID != "" || result.SessionID != "" || screens.Load() != 1 {
			t.Fatal("a breached signup was not the journaled typed refusal", err, result.Outcome, screens.Load())
		}
		users, audits := counts()
		if users != usersBefore || audits != auditsBefore+1 {
			t.Fatal("the refusal created an account or did not stage exactly one denied audit", users-usersBefore, audits-auditsBefore)
		}
		var denied int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE action='identity.password.signup' AND outcome='denied'`).Scan(&denied); err != nil || denied != 1 {
			t.Fatal("the refusal's audit is not a denial", denied, err)
		}
		q, _, qerr := result.Recovery.Bindings()
		if qerr != nil {
			t.Fatal("the refused signup returned no recovery bindings", qerr)
		}
		{
			id, _ := base64.RawURLEncoding.DecodeString(string(q.CommandID))
			var messages, grants int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1),(SELECT count(*) FROM capability_identity_one_use WHERE origin_command_id=$2)`, id, string(q.CommandID)).Scan(&messages, &grants); err != nil || messages != 0 || grants != 0 {
				t.Fatal("the refused signup prepared a verification grant or delivery", messages, grants, err)
			}
		}
		replay, err := service.Signup(ctx, r)
		if !refused(err) || replay.Outcome != identity.CommitOutcomeNotCommitted || screens.Load() != 1 {
			t.Fatal("a same-key replay did not return the journaled refusal without screening", err, replay.Outcome, screens.Load())
		}
		{
			recovered, err := service.RecoverSignup(ctx, password.SignupRecoveryRequest{Recovery: result.Recovery, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Network: r.Network, Device: r.Device})
			if !refused(err) || recovered.Outcome != identity.CommitOutcomeNotCommitted || screens.Load() != 1 {
				t.Fatal("recovery did not observe the journaled refusal", err, recovered.Outcome)
			}
		}
		if users, audits := counts(); users != usersBefore || audits != auditsBefore+1 {
			t.Fatal("a replay or recovery changed state", users-usersBefore, audits-auditsBefore)
		}
		breached.Store(false)
		clean, err := service.Signup(ctx, fresh("clean-signup@example.test", 'R'))
		if err != nil || clean.Outcome != identity.CommitOutcomeCommitted || !clean.VerificationRequired {
			t.Fatal("a clean signup after a refusal did not commit", err, clean.Outcome)
		}
	})
}
