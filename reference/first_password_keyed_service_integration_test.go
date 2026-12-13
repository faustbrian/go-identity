//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgresNativeKeyedFirstPasswordService(t *testing.T) {
	for _, mode := range []string{"commit", "wrong-code", "lost-ack"} {
		t.Run(mode, func(t *testing.T) {
			fixture := &referenceFirstPasswordSourceFixture{afterSignin: func(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource) {
				proveReferenceNativeKeyedFirstPassword(t, ctx, f, features, workers, messages, source, mode)
			}}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, firstPasswordSource: fixture}, false, true, false, false, true, false)
			if !fixture.proven {
				t.Fatal("real passwordless account and original Email OTP source were not exercised")
			}
		})
	}
}

// Request-key admission authorizes only this original user's set intent. The
// native service still checks the original committed OTP/source and action.
type referenceKeyedFirstPasswordPolicy struct {
	referenceNativeFirstPasswordPolicy
}

func (p referenceKeyedFirstPasswordPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if dc.PolicyRevision == 9 && dc.Request.Tenant == otpTenant && dc.Request.Subject.Kind == authorization.SubjectUser && dc.Request.Subject.ID == authorization.SubjectID(p.user) && dc.Request.Action == "identity.password.set" && dc.Request.Resource.Type == "identity.request-admission" && dc.Request.Resource.ID == "identity.password.set" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return p.referenceNativeFirstPasswordPolicy.Decide(ctx, dc)
}

func proveReferenceNativeKeyedFirstPassword(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, mode string) {
	t.Helper()
	fixture := prepareReferenceNativeFirstPassword(t, ctx, f, workers, messages, source)
	requestKeys := fixture.requestKeys
	requestKeys.Policy.Authorization = referenceKeyedFirstPasswordPolicy{referenceNativeFirstPasswordPolicy{user: source.user}}
	config, err := passwordpg.NewKeyedFirstPasswordConfig(requestKeys, [32]byte{0x73}, "issue-envelope")
	if err != nil {
		t.Fatal("native keyed first-password configuration unavailable", err)
	}
	fresh := func(pool *database.Pool) *passwordpg.KeyedFirstPasswordService {
		t.Helper()
		native, err := passwordpg.NewFirstPasswordService(pool, fixture.config)
		if err != nil {
			t.Fatal("native first-password service reconstruction failed", err)
		}
		service, err := passwordpg.NewKeyedFirstPasswordService(native, config, fixture.keys)
		if err != nil {
			t.Fatal("native keyed first-password service reconstruction failed", err)
		}
		return service
	}
	const passwordBytes = "synthetic-keyed-first-password"
	newSecret := func(value string) primitive.Secret {
		t.Helper()
		secret, err := primitive.NewSecret([]byte(value))
		if err != nil {
			t.Fatal("invalid disposable first-password candidate")
		}
		t.Cleanup(secret.Destroy)
		return secret
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-original-keyed-first-password"))
	if err != nil {
		t.Fatal("invalid original first-password request key")
	}
	request := passwordpg.KeyedFirstPasswordRequest{TenantID: otpTenant, UserID: source.user, SendCommandID: fixture.sendCommandID, Flow: source.flow, Code: fixture.code, Password: newSecret(passwordBytes), Caller: source.caller, Network: "127.0.0.1", IdempotencyKey: key}
	if mode == "wrong-code" {
		request.Code = fixture.wrongCode
	}
	originalSession := firstPasswordOriginalSessionSnapshot(t, ctx, f, source)
	firstPool := f.pool
	var fault *completionCommitFault
	if mode == "lost-ack" {
		fault = &completionCommitFault{}
		firstPool = firstPasswordNativeLostCommitPool(t, ctx, f.pool, fault)
		fault.armed.Store(true)
	}
	out, setErr := fresh(firstPool).Set(ctx, request)
	request.Password.Destroy()
	if _, err := identity.ParseCommandID(string(out.CommandID)); err != nil {
		t.Fatal("keyed first-password did not retain the original server-owned command")
	}
	committed := mode != "wrong-code"
	if mode == "lost-ack" {
		if setErr == nil || out.Outcome != identity.CommitOutcomeUnknown || out.CredentialVersion != 0 || !fault.hit.Load() {
			t.Fatal("keyed lost acknowledgement did not preserve the original uncertain commit", setErr, out.Outcome)
		}
	} else if committed {
		if setErr != nil || out.Outcome != identity.CommitOutcomeCommitted || out.CredentialVersion != 1 {
			t.Fatal("genuine keyed first-password did not commit initial credential version one", setErr, out.Outcome)
		}
	} else if setErr == nil || out.Outcome != identity.CommitOutcomeNotCommitted || out.CredentialVersion != 0 {
		t.Fatal("genuine wrong-code input did not retain its native terminal denial", setErr, out.Outcome)
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, committed)
	originalAttempt := firstPasswordKeyedAttempt(t, ctx, f, fixture.sendCommandID)
	if originalAttempt.used != 1 || committed && (originalAttempt.failed != 0 || originalAttempt.state != "finalized") || !committed && (originalAttempt.failed != 1 || originalAttempt.state == "finalized") {
		t.Fatal("keyed first-password did not preserve exactly one native OTP attempt")
	}
	if fixture.providerCalls.Load() != 1 || firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("keyed initial work repeated screening or changed the original session/family and epochs")
	}
	originalVerifier := firstPasswordKeyedVerifier(t, ctx, f, source.user, committed)
	counterSnapshot := func() string {
		t.Helper()
		var snapshot string
		var charges int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.counter_charges WHERE tenant_id=$1 AND operation='identity.password.set'`, otpTenant).Scan(&charges); err != nil || charges != 1 {
			t.Fatal("keyed lost acknowledgement did not retain exactly one original counter charge", err, charges)
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(w) ORDER BY to_jsonb(w)::text)::text FROM risk_store.counter_windows w WHERE tenant_id=$1 AND operation='identity.password.set'`, otpTenant).Scan(&snapshot); err != nil {
			t.Fatal("original keyed first-password counter state unavailable", err)
		}
		return snapshot
	}
	var originalCounters string
	if mode == "lost-ack" {
		originalCounters = counterSnapshot()
	}
	assertUnchanged := func() {
		t.Helper()
		firstPasswordAssertMaterial(t, ctx, f, source.user, committed)
		if firstPasswordKeyedAttempt(t, ctx, f, fixture.sendCommandID) != originalAttempt || fixture.providerCalls.Load() != 1 || firstPasswordKeyedVerifier(t, ctx, f, source.user, committed) != originalVerifier || firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
			t.Fatal("keyed reconciliation repeated OTP/password work or changed original material and authority")
		}
		if mode == "lost-ack" && counterSnapshot() != originalCounters {
			t.Fatal("keyed lost-acknowledgement recovery changed original counter state")
		}
		var mappings, commands int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity.request_key_mappings WHERE namespace=$1 AND tenant_id=$2 AND actor_id=$3 AND actor_kind='user' AND method='POST' AND route_id='identity.password.set'),
(SELECT count(*) FROM identity.commands WHERE tenant_id=$2 AND purpose='identity.password.set')`, requestKeys.Namespace, string(otpTenant), string(source.user)).Scan(&mappings, &commands); err != nil || mappings != 1 || commands != 1 {
			t.Fatal("keyed replay did not retain exactly one original namespace mapping and command", err, mappings, commands)
		}
	}
	if mode == "lost-ack" {
		query := identity.RecoveryQuery{CommandID: out.CommandID, TenantID: otpTenant, UserID: source.user, RecordID: "password", ActorID: identity.ActorID(source.user), ActorKind: authorization.SubjectUser, OperationID: "identity.password.set"}
		history, err := fresh(f.pool).Recover(ctx, query, source.caller)
		if err != nil || history.CommandID != out.CommandID || history.Outcome != identity.CommitOutcomeCommitted || history.CredentialVersion != 1 {
			t.Fatal("secret-free keyed recovery did not recover original committed metadata", err, history.Outcome)
		}
		out = history
		assertUnchanged()
	}
	for range 2 {
		// A fresh Secret with identical bytes and reconstructed native service
		// must find history, not compare/hash/consume the original input again.
		request.Password = newSecret(passwordBytes)
		replay, err := fresh(f.pool).Set(ctx, request)
		request.Password.Destroy()
		if replay != out || committed && err != nil || !committed && err == nil {
			t.Fatal("exact keyed retry lost its original native success or denial", err, replay.Outcome)
		}
		assertUnchanged()
	}
	for _, changed := range []string{"password", "code"} {
		candidate := request
		candidate.Password = newSecret(passwordBytes)
		if changed == "password" {
			candidate.Password.Destroy()
			candidate.Password = newSecret("synthetic-changed-first-password")
		} else if committed {
			candidate.Code = fixture.wrongCode
		} else {
			candidate.Code = fixture.code
		}
		result, err := fresh(f.pool).Set(ctx, candidate)
		candidate.Password.Destroy()
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) || result.Outcome != identity.CommitOutcomeConflict || result.CredentialVersion != 0 {
			t.Fatal("changed input reused the original request key instead of conflicting before HIBP", changed, err, result.Outcome)
		}
		assertUnchanged()
	}
	if committed {
		secret := newSecret(passwordBytes)
		firstPasswordProvePasswordSignin(t, ctx, f, features, fixture.evaluation, source.user, secret)
	}
}

type firstPasswordKeyedAttemptSnapshot struct {
	used, failed int
	state        string
}

func firstPasswordKeyedAttempt(t *testing.T, ctx context.Context, f liveStores, command identity.CommandID) firstPasswordKeyedAttemptSnapshot {
	t.Helper()
	var result firstPasswordKeyedAttemptSnapshot
	if err := f.pool.Raw().QueryRow(ctx, `SELECT used_attempts,failed_attempts,state FROM otp_store.challenges WHERE tenant_id=$1 AND challenge_id=$2`, otpTenant, string(command)).Scan(&result.used, &result.failed, &result.state); err != nil {
		t.Fatal("original keyed first-password OTP accounting unavailable", err)
	}
	return result
}

func firstPasswordKeyedVerifier(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, present bool) [32]byte {
	t.Helper()
	repository, err := passwordpg.NewRepository(f.pool, f.config.PasswordSignin.Native.Repository)
	if err != nil {
		t.Fatal("native first-password repository unavailable", err)
	}
	stored, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: otpTenant, SubjectID: user})
	if !present {
		if !errors.Is(err, password.ErrCredentialAbsent) {
			t.Fatal("wrong-code attempt created or obscured password material")
		}
		return [32]byte{}
	}
	if err != nil || stored.Authority().Credential.Version != 1 || stored.EncodedHash().String() == "" {
		t.Fatal("initial password verifier or credential version one unavailable")
	}
	return sha256.Sum256([]byte(stored.EncodedHash().String()))
}
