//go:build integration

package reference_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresAPIKeyValkeyProjectionEviction(t *testing.T) {
	if os.Getenv("APIKEY_VALKEY_ENDPOINT") == "" {
		t.Skip("requires an explicit local TLS Valkey fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	f := newReferenceAPIKeyAccountBlockFixture(t, ctx)
	owner := registerReferenceOrganizationHuman(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "valkey-eviction-owner")
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	c := f.config
	configureReferenceAPIKey(t, &c, f.origin)
	configureReferenceAPIKeyValkeyQuota(t, &c)
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	signin.MFA, signin.TOTP = nil, nil
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	c.UserStatusAdministration, c.HTTPUserStatusAdministration = nil, nil
	c.PasswordVerification, c.PasswordChange, c.HTTPPasswordVerification, c.HTTPPasswordChange = nil, nil, nil, nil
	c.MFAEnrollment, c.HTTPMFAEnrollment, c.HTTPMFA = nil, nil, nil
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, c, f.deps, []deliverypg.WorkerConfig{f.worker})
	// Shared prerequisites are already installed by the genuine signup graph;
	// the single-factor key graph adds only its own independent history.
	request := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"identity/apikey/postgres"})
	request.CommandID, request.IdempotencyKey = "migration_apikey_eviction_0001", key("apply-api-key-eviction")
	if out, err := nativeStores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("eviction native API-key migrations", err)
	}
	db := stdlib.OpenDBFromPool(f.live.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_key_quotas")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.QuotaMigrationSource{Version: 7101}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("eviction native quota prerequisite", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal("eviction native graph initialization", err)
	}
	native, err := nativeFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, nativeFeatures, c, f.origin, owner.user, "valkey-eviction-owner@example.invalid")
	issued, err := native.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key("reference-valkey-eviction-key"), Name: "Reference eviction projection", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine eviction key issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != owner.user || record.Status != apikey.KeyActive {
		t.Fatal("eviction witness lacks a genuine active user key")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original eviction key reveal unavailable")
	}
	secret, err := apikey.ParseSecret(wire)
	wire = ""
	if err != nil {
		t.Fatal("original eviction credential malformed")
	}
	spec := c.APIKey.Configuration.Spec()
	attempt := func() apikey.AtomicVerificationRequest {
		return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	}
	observeProjection, evict := selectReferenceAPIKeyValkeyProjectionControl(t, &c, f.live, owner.user)
	_, selectedFeatures := composeReferenceAPIKeyGraph(t, c, f.deps, []deliverypg.WorkerConfig{f.worker})
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal("eviction selected graph initialization", err)
	}
	selected, err := selectedFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	type persisted struct {
		balance, effects int64
		observedAt       time.Time
	}
	observe := func() persisted {
		t.Helper()
		var out persisted
		err := f.live.pool.Raw().QueryRow(ctx, `SELECT balance::bigint,observed_at,
 (SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$3)
 FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, otpTenant, spec.ID, string(record.ID)).Scan(&out.balance, &out.observedAt, &out.effects)
		if err != nil {
			t.Fatal("eviction persisted native quota observation", err)
		}
		return out
	}
	assertAccepted := func(out apikey.AtomicVerificationResult, request apikey.AtomicVerificationRequest, remaining uint64) {
		t.Helper()
		if out.Validate() != nil || out.AttemptID != request.AttemptID || out.State != apikey.VerificationAttemptDebited || out.Outcome != identity.CommitOutcomeCommitted || out.Result == nil || out.Quota == nil || out.Quota.Remaining != remaining {
			t.Fatal("eviction lost the supplied native attempt or known quota debit")
		}
		result := out.Result
		if result.ValidateAt(c.APIKey.Configuration, time.Now()) != nil || result.Record.ID != record.ID || result.Owner != record.Owner || len(result.Grant) != 1 || result.Grant[0] != "invoice.read" || result.ValidUntil.Sub(result.ReadStartedAt) > 20*time.Second {
			t.Fatal("eviction changed current owner, grant or source freshness bound")
		}
		var effects int64
		if err := f.live.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2 AND key_id=$3 AND fingerprint=$4`, otpTenant, string(request.AttemptID), string(record.ID), out.Fingerprint[:]).Scan(&effects); err != nil || effects != 1 {
			t.Fatal("eviction lacks one exact persisted native attempt effect", err)
		}
	}
	assertPublished := func(result apikey.VerificationResult) {
		t.Helper()
		expiry, err := observeProjection(ctx, result)
		if err != nil || expiry.IsZero() || expiry.UnixMilli() != result.ValidUntil.UnixMilli() || !time.Now().Before(expiry) {
			t.Fatal("eviction projection lacks the original absolute physical deadline", err)
		}
	}
	remove := func(result apikey.VerificationResult) {
		t.Helper()
		if err := evict(ctx, result); err != nil {
			t.Fatal("exact owned projection deletion failed", err)
		}
		if expiry, err := observeProjection(ctx, result); err != nil || !expiry.IsZero() {
			t.Fatal("exact owned projection survived deletion", err)
		}
	}
	coldRequest := attempt()
	cold, err := selected.VerifyAndConsume(ctx, coldRequest)
	if err != nil {
		t.Fatal("eviction cold native verification", err)
	}
	assertAccepted(cold, coldRequest, 5)
	assertPublished(*cold.Result)
	before := observe()
	warmRequest := attempt()
	warm, err := selected.VerifyAndConsume(ctx, warmRequest)
	if err != nil {
		t.Fatal("eviction warm native verification", err)
	}
	assertAccepted(warm, warmRequest, 4)
	if warm.Result.ValidUntil.After(cold.Result.ValidUntil) || warm.Fingerprint == cold.Fingerprint {
		t.Fatal("warm metadata renewed old authority or reused another debit")
	}
	assertPublished(*warm.Result)
	const tokenUnits int64 = int64(time.Hour / time.Microsecond)
	assertDebit := func(before, after persisted) {
		t.Helper()
		elapsed := after.observedAt.Sub(before.observedAt).Microseconds()
		if elapsed < 0 || after.balance != before.balance+elapsed-tokenUnits || after.effects != before.effects+1 {
			t.Fatal("eviction did not preserve exactly one continuously refilled native debit")
		}
	}
	after := observe()
	assertDebit(before, after)
	remove(*warm.Result)

	// A cache miss during exact retry must not turn old native custody into
	// freshly timed authority, even though no old ciphertext remains to narrow it.
	replayed, err := selected.VerifyAndConsume(ctx, coldRequest)
	if err != nil {
		t.Fatal("evicted exact native retry", err)
	}
	assertAccepted(replayed, coldRequest, 5)
	if replayed.Fingerprint != cold.Fingerprint || replayed.Original != cold.Original || *replayed.Quota != *cold.Quota || replayed.Result.ReadStartedAt != cold.Result.ReadStartedAt || replayed.Result.VerifiedAt != cold.Result.VerifiedAt || replayed.Result.ValidUntil.After(cold.Result.ValidUntil) || observe() != after {
		t.Fatal("evicted replay renewed original authority, changed custody or debited twice")
	}
	assertPublished(*replayed.Result)
	remove(*replayed.Result)

	recoveryRequest := attempt()
	recovered, err := selected.VerifyAndConsume(ctx, recoveryRequest)
	if err != nil {
		t.Fatal("evicted projection current native recovery", err)
	}
	assertAccepted(recovered, recoveryRequest, 3)
	if recovered.Fingerprint == warm.Fingerprint || !recovered.Result.ReadStartedAt.After(warm.Result.ReadStartedAt) || !recovered.Result.ValidUntil.After(warm.Result.ValidUntil) {
		t.Fatal("new recovery attempt reused discarded authority rather than a current source read")
	}
	before, after = after, observe()
	assertDebit(before, after)
	assertPublished(*recovered.Result)
	remove(*recovered.Result)

	revoked, err := native.Revoke(ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: key("reference-valkey-eviction-revoke"), KeyID: record.ID, ExpectedVersion: record.Version, Network: "127.0.0.1"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("eviction real native revocation", err)
	}
	before = observe()
	deniedRequest := attempt()
	denied, err := selected.VerifyAndConsume(ctx, deniedRequest)
	var unknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(err, &unknown) || unknown.AttemptID != deniedRequest.AttemptID || denied.Validate() != nil || denied.AttemptID != deniedRequest.AttemptID || denied.Result != nil || denied.Quota != nil || denied.State != apikey.VerificationAttemptPossibleDebit || denied.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("evicted revoked key disclosed a principal or changed native uncertainty", err)
	}
	if expiry, err := observeProjection(ctx, *recovered.Result); err != nil || !expiry.IsZero() || observe() != before {
		t.Fatal("revoked eviction recovery published metadata or changed native quota", err)
	}
	nativeDenied, nativeErr := native.VerifyAndConsume(ctx, deniedRequest)
	var nativeUnknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(nativeErr, &nativeUnknown) || nativeUnknown.AttemptID != deniedRequest.AttemptID || nativeDenied != denied || observe() != before {
		t.Fatal("evicted denial diverged from the exact native same-ID retry", nativeErr)
	}
}
