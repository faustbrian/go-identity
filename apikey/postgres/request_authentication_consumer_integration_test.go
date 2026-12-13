//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	database "github.com/faustbrian/go-postgres"
)

// Reuse the existing real signup/signin, key issuance and native verification
// consumer graph. This test adds no store, authority, HTTP handler or issuer.
// Cookies are an HTTP response concern; that boundary remains separately owned.
func nativeRequestAuthenticator(t *testing.T, c apikeypg.ServiceConfig, source apikey.AtomicVerifier, original apikey.AtomicVerificationRequest) (*apikey.AuthenticatorAdapter, apikey.RequestAuthenticationRequest) {
	t.Helper()
	wire, err := original.Secret.Reveal()
	if err != nil {
		t.Fatal("original issued credential unavailable to request transport")
	}
	adapter, err := apikey.NewAuthenticatorAdapter(apikey.AuthenticatorConfig{
		Enabled: true, Header: "x-api-key", Configuration: c.Configuration,
		Verifier: source, Clock: c.Clock, DebitAmount: 1,
	})
	if err != nil {
		t.Fatal("native request authentication composition", err)
	}
	return adapter, apikey.RequestAuthenticationRequest{
		AttemptID: original.AttemptID, TenantID: original.TenantID, Candidate: original.Candidate,
		RequiredPermissions: slices.Clone(original.RequiredPermissions),
		Headers:             []apikey.RequestHeader{{Name: "X-Api-Key", Value: wire}},
	}
}

type nativeRequestEffects struct {
	sessions, issuances, keyCommands int
}

func observeNativeRequestEffects(t *testing.T, f nativeConsumerFixture, keyID apikey.KeyID) nativeRequestEffects {
	t.Helper()
	var out nativeRequestEffects
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$3)`,
		baselineTenant, string(f.user), string(keyID)).Scan(&out.sessions, &out.issuances, &out.keyCommands)
	if err != nil {
		t.Fatal("native request effect observation", err)
	}
	return out
}

func observeNativeRequestBucket(t *testing.T, f nativeConsumerFixture, configurationID string, keyID apikey.KeyID) (string, time.Time) {
	t.Helper()
	var balance string
	var observed time.Time
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT balance::text,observed_at FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`,
		baselineTenant, configurationID, string(keyID)).Scan(&balance, &observed)
	if err != nil {
		t.Fatal("native request quota observation", err)
	}
	return balance, observed
}

func TestNativeRequestAuthenticationOneDebitReuseAndRevocation(t *testing.T) {
	f := setupNativeConsumer(t)
	installQuota(t, f)
	c := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 2, RefillAmount: 1, RefillInterval: time.Hour})
	source, record, original := quotaKey(t, f, c)
	primary := &countedCachePrimary{source: source}
	adapter, request := nativeRequestAuthenticator(t, c, primary, original)
	before := observeNativeRequestEffects(t, f, record.ID)
	if before.sessions == 0 || before.issuances == 0 {
		t.Fatal("native request witness did not start from a genuine existing user session")
	}

	requestContext, endRequest := context.WithTimeout(f.ctx, 5*time.Second)
	defer endRequest()
	out, err := adapter.Authenticate(requestContext, request)
	if err != nil || !out.Selected || out.Verification.Validate() != nil || out.Verification.State != apikey.VerificationAttemptDebited || out.Verification.Result == nil || out.Verification.Quota == nil || out.Verification.Quota.Remaining != 1 || primary.calls.Load() != 1 {
		t.Fatal("request authentication did not preserve exactly one genuine quota debit", err)
	}
	if out.Verification.AttemptID != original.AttemptID || out.Verification.Result.Record.ID != record.ID || out.Verification.Result.Owner.Spec().Kind != apikey.OwnerUser || out.Verification.Result.Owner.Spec().UserID != f.user {
		t.Fatal("request authentication changed original attempt, credential or true user owner")
	}
	after := observeNativeRequestEffects(t, f, record.ID)
	if after.sessions != before.sessions || after.issuances != before.issuances || after.keyCommands != before.keyCommands+1 {
		t.Fatal("API-key request minted a session or more than one native attempt")
	}
	balance, observed := observeNativeRequestBucket(t, f, c.Configuration.Spec().ID, record.ID)
	if balance != "3600000000" {
		t.Fatal("native request consumed other than one of two finite tokens")
	}
	originalDeadline := out.Principal.ValidUntil()
	for range 3 {
		now := c.Clock.Now()
		subject, err := out.Principal.Authorize(baselineTenant, []string{"invoice.read"}, now)
		if err != nil || subject.Kind != authorization.SubjectUser || subject.ID != authorization.SubjectID(f.user) {
			t.Fatal("downstream native request check lost exact USER authority", err)
		}
		provenance := out.Principal.Verification()
		if !slices.Equal(provenance.Result.Grant, out.Verification.Result.Grant) || provenance.AttemptID != original.AttemptID || !out.Principal.ValidUntil().Equal(originalDeadline) {
			t.Fatal("downstream request checks widened or renewed original authority")
		}
	}
	if _, err := out.Principal.Authorize("another-tenant", nil, c.Clock.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("native principal crossed tenant scope")
	}
	if _, err := out.Principal.Authorize(baselineTenant, []string{"invoice.delete"}, c.Clock.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("native principal added an ungranted permission")
	}
	reused := observeNativeRequestEffects(t, f, record.ID)
	reusedBalance, reusedObserved := observeNativeRequestBucket(t, f, c.Configuration.Spec().ID, record.ID)
	if reused != after || reusedBalance != balance || !reusedObserved.Equal(observed) || primary.calls.Load() != 1 {
		t.Fatal("downstream reuse created another native command, debit, refill or session")
	}
	endRequest()
	if _, err := out.Principal.Authorize(baselineTenant, nil, c.Clock.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("completed native request retained usable principal")
	}

	key, err := identity.NewIdempotencyKey([]byte("native-request-authentication-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := source.Revoke(f.ctx, apikey.Revocation{Authentication: f.caller, IdempotencyKey: key, KeyID: record.ID, ExpectedVersion: out.Verification.Result.Record.Version, Network: "192.0.2.1"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native request key revocation did not commit", err)
	}
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	denied, err := adapter.Authenticate(f.ctx, request)
	if err == nil || denied.Verification.Result != nil || primary.calls.Load() != 2 {
		t.Fatal("next request authenticated a natively revoked key or retried verification", err)
	}
	if _, err := denied.Principal.Authorize(baselineTenant, nil, c.Clock.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("revoked native request carried a usable principal")
	}
	deniedBalance, deniedObserved := observeNativeRequestBucket(t, f, c.Configuration.Spec().ID, record.ID)
	if deniedBalance != balance || !deniedObserved.Equal(observed) {
		t.Fatal("denied revoked request spent remaining quota")
	}
	final := observeNativeRequestEffects(t, f, record.ID)
	if final.sessions != before.sessions || final.issuances != before.issuances {
		t.Fatal("revoked request minted durable session state")
	}
}

func TestNativeRequestAuthenticationLostCommitCannotMintPrincipal(t *testing.T) {
	f := setupNativeConsumer(t)
	installQuota(t, f)
	c := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 2, RefillAmount: 1, RefillInterval: time.Hour})
	source, record, original := quotaKey(t, f, c)
	fault := &legacyCommitFault{marker: []byte("INSERT INTO identity_api_keys.quotas")}
	faulted, err := database.Connect(f.ctx, database.Config{DSN: f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
		config.ConnConfig.DialFunc = fault.dial
		return nil
	}})
	if err != nil {
		t.Fatal("native request lost-commit connection", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := faulted.Close(ctx); err != nil {
			t.Error("native request fault pool cleanup", err)
		}
	})
	faultService, err := apikeypg.NewService(faulted, c)
	if err != nil {
		t.Fatal(err)
	}
	primary := &countedCachePrimary{source: faultService}
	adapter, request := nativeRequestAuthenticator(t, c, primary, original)
	before := observeNativeRequestEffects(t, f, record.ID)
	out, err := adapter.Authenticate(f.ctx, request)
	var unknown apikey.ErrDebitOutcomeUnknown
	if !fault.hit.Load() || !errors.As(err, &unknown) || unknown.AttemptID != original.AttemptID || out.Verification.AttemptID != original.AttemptID || out.Verification.State != apikey.VerificationAttemptPossibleDebit || out.Verification.Result != nil || primary.calls.Load() != 1 {
		t.Fatal("real lost COMMIT did not preserve original possible-debit without retry", err)
	}
	if _, err := out.Principal.Authorize(baselineTenant, nil, c.Clock.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("ambiguous original debit minted a request principal")
	}
	query := apikey.VerificationReconcileQuery{AttemptID: original.AttemptID, TenantID: original.TenantID, Fingerprint: out.Verification.Fingerprint, Original: out.Verification.Original}
	if err := query.Validate(); err != nil {
		t.Fatal("lost-commit request lost its exact secret-free recovery binding", err)
	}
	// This is the existing status-only native inquiry, not authentication or a
	// replacement attempt. The opaque principal can only come from Authenticate.
	var history apikey.AtomicVerificationResult
	deadline := time.Now().Add(8 * time.Second)
	for {
		history, err = source.ReconcileVerifyAndConsume(f.ctx, query)
		if err == nil && history.State == apikey.VerificationAttemptDebited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("native request original debit did not reconcile", err)
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-f.ctx.Done():
			t.Fatal("native request reconciliation canceled")
		}
	}
	if history.Validate() != nil || history.AttemptID != original.AttemptID || history.Fingerprint != out.Verification.Fingerprint || history.Quota == nil || history.Quota.Remaining != 1 || history.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("status inquiry replaced the original debit or attempt")
	}
	if _, err := out.Principal.Authorize(baselineTenant, nil, c.Clock.Now()); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("reconciliation upgraded an ambiguous request into usable authority")
	}
	after := observeNativeRequestEffects(t, f, record.ID)
	if after.sessions != before.sessions || after.issuances != before.issuances || after.keyCommands != before.keyCommands+1 || primary.calls.Load() != 1 {
		t.Fatal("lost-commit handling minted session state or another original native attempt")
	}
	balance, _ := observeNativeRequestBucket(t, f, c.Configuration.Spec().ID, record.ID)
	if balance != "3600000000" {
		t.Fatal("lost-commit handling debited more than the original one token")
	}
}
