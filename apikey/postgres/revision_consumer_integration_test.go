//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
)

func installRevisionMigration(t *testing.T, f nativeConsumerFixture) {
	t.Helper()
	steps, err := (apikeypg.RevisionMigrationSource{Version: 7102}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_key_revisions")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(steps), backend)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(f.ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("selected revision schema installation", err)
	}
	if out, err := runner.Up(f.ctx); err != nil || len(out.Records()) != 0 {
		t.Fatal("selected revision schema changed installed history", err)
	}
}

func TestGenuineRetainedRevisionMigrationPreservesOriginalAttempt(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	installQuota(t, f)
	configuration := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 8, RefillAmount: 1, RefillInterval: time.Hour})
	old, record, request := quotaKey(t, f, configuration)
	original, err := old.VerifyAndConsume(f.ctx, request)
	if err != nil || original.Result == nil || original.Quota == nil || original.Quota.Remaining != 7 {
		t.Fatal("original active revision did not authenticate/debit", err)
	}
	if replay, err := old.VerifyAndConsume(f.ctx, request); err != nil || replay.Result == nil || replay.Fingerprint != original.Fingerprint || replay.Quota == nil || *replay.Quota != *original.Quota {
		t.Fatal("unchanged old service lost its original positive before migration", err)
	}
	installRevisionMigration(t, f)
	var epochWire string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID).Scan(&epochWire); err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseUint(epochWire, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	currentSpec := configuration.Configuration.Spec()
	currentSpec.Revision++
	configuration.Configuration, err = apikey.NewConfiguration(currentSpec)
	if err != nil {
		t.Fatal(err)
	}
	retainedSpec := currentSpec
	retainedSpec.Revision, retainedSpec.State = request.ConfigurationRevision, apikey.ConfigurationVerifyOnly
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(5 * time.Second).Truncate(time.Microsecond)
	configuration.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}
	selected, err := apikeypg.NewService(f.pool, configuration)
	if err != nil {
		t.Fatal("explicit compatible current plus retained composition", err)
	}
	if err := selected.CheckConfiguration(f.ctx, baselineTenant); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("new deployment trusted unadopted current configuration", err)
	}
	for _, target := range []struct {
		tenant identity.TenantID
		epoch  uint64
	}{{baselineTenant, epoch + 1}, {"missing-tenant", epoch}} {
		var conflict identity.ConflictError
		if err := selected.MigrateConfigurationRevision(f.ctx, target.tenant, target.epoch); !errors.As(err, &conflict) {
			t.Fatal("migration did not compare exact existing parent/epoch", err)
		}
	}
	if err := selected.MigrateConfigurationRevision(f.ctx, baselineTenant, epoch); err != nil {
		t.Fatal("selected exact active-to-retained migration refused", err)
	}
	if err := selected.CheckRevisionMigration(f.ctx, baselineTenant); err != nil {
		t.Fatal("exact installation could not be observed without reprovisioning", err)
	}
	var conflict identity.ConflictError
	if err := selected.MigrateConfigurationRevision(f.ctx, baselineTenant, epoch); !errors.As(err, &conflict) {
		t.Fatal("migration replay overwrote retained history/cutoff", err)
	}
	if err := selected.InitializeConfiguration(f.ctx, baselineTenant); !errors.As(err, &conflict) {
		t.Fatal("absent-only initialization reset an installed migration", err)
	}
	assertOriginal := func(t *testing.T, out apikey.AtomicVerificationResult, err error, principal bool) {
		t.Helper()
		if out.Validate() != nil || out.Outcome != identity.CommitOutcomeCommitted || out.State != apikey.VerificationAttemptDebited || out.Fingerprint != original.Fingerprint || out.Original != original.Original || out.Quota == nil || *out.Quota != *original.Quota || (out.Result != nil) != principal {
			t.Fatal("original custody/debit changed across configuration migration", err)
		}
		if principal && (err != nil || out.Result.ValidUntil.After(until) || out.Result.VerifiedAt != original.Result.VerifiedAt || out.Result.ReadStartedAt != original.Result.ReadStartedAt) {
			t.Fatal("retained replay reset original authority or exceeded cutoff", err)
		}
		if !principal && !errors.Is(err, apikey.ErrDenied) {
			t.Fatal("retired/expired original did not deny its principal", err)
		}
	}
	stale, err := old.VerifyAndConsume(f.ctx, request)
	assertOriginal(t, stale, err, false)
	replay, err := selected.VerifyAndConsume(f.ctx, request)
	assertOriginal(t, replay, err, true)
	query := apikey.VerificationReconcileQuery{AttemptID: request.AttemptID, TenantID: request.TenantID, Fingerprint: original.Fingerprint, Original: original.Original}
	history, err := selected.ReconcileVerifyAndConsume(f.ctx, query)
	assertOriginal(t, history, err, true)
	use := request
	use.AttemptID = apikey.VerificationAttemptID(commandID(t))
	verified, err := selected.VerifyAndConsume(f.ctx, use)
	if err != nil || verified.Result == nil || verified.Result.Record.ConfigurationRevision != request.ConfigurationRevision || verified.Result.ValidUntil.After(until) || verified.Quota == nil || verified.Quota.Remaining != 6 {
		t.Fatal("real old stored revision did not authenticate under bounded current authority", err)
	}
	var balance, xmin string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT balance::text,xmin::text FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, request.ConfigurationID, string(record.ID)).Scan(&balance, &xmin); err != nil {
		t.Fatal(err)
	}
	assertNoDebit := func() {
		t.Helper()
		var afterBalance, afterXmin string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT balance::text,xmin::text FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, request.ConfigurationID, string(record.ID)).Scan(&afterBalance, &afterXmin); err != nil || afterBalance != balance || afterXmin != xmin {
			t.Fatal("replay/denial changed original bucket state", err)
		}
	}
	var effectBefore []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2`, baselineTenant, string(request.AttemptID)).Scan(&effectBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	denied := request
	denied.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := selected.VerifyAndConsume(f.ctx, denied); err == nil || out.Result != nil {
		t.Fatal("disabled retained child acquired a principal")
	}
	assertNoDebit()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=true WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("revision-successor-create"))
	issued, err := selected.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "current revision", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.31"})
	if err != nil {
		t.Fatal("current revision lost sole issuance", err)
	}
	currentRecord, ok := issued.Record()
	if !ok || currentRecord.ConfigurationRevision != currentSpec.Revision {
		t.Fatal("retained revision was used for new issuance")
	}
	secretWire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(secretWire)
	if err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(time.Until(until) + 10*time.Millisecond)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	case <-timer.C:
	}
	denied.AttemptID = apikey.VerificationAttemptID(commandID(t))
	// A finite retained revision past its cutoff is observe-only: an unseen
	// attempt gets the same undisclosed shape as a withdrawn configuration.
	var unknown apikey.ErrDebitOutcomeUnknown
	expired, expiredErr := selected.VerifyAndConsume(f.ctx, denied)
	if !errors.As(expiredErr, &unknown) || expired.State != apikey.VerificationAttemptPossibleDebit || expired.Result != nil || expired.Quota != nil {
		t.Fatal("expired retained revision authenticated or disclosed a new attempt", expiredErr)
	}
	// On this finite profile, too, the answer past the cutoff must be
	// indistinguishable from a withdrawn configuration's.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.configurations SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	withdrawnUse := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: currentRecord.ConfigurationID, ConfigurationRevision: currentRecord.ConfigurationRevision, Candidate: currentRecord.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	withdrawn, withdrawnErr := selected.VerifyAndConsume(f.ctx, withdrawnUse)
	reconcileOf := func(out apikey.AtomicVerificationResult) string {
		if out.Fingerprint == ([32]byte{}) {
			return "unreconcilable"
		}
		got, err := selected.ReconcileVerifyAndConsume(f.ctx, apikey.VerificationReconcileQuery{AttemptID: out.AttemptID, TenantID: out.Original.TenantID, Fingerprint: out.Fingerprint, Original: out.Original})
		return fmt.Sprintf("%T state=%v outcome=%v principal=%v quota=%v", err, got.State, got.Outcome, got.Result != nil, got.Quota != nil)
	}
	withdrawnReconciled := reconcileOf(withdrawn)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.configurations SET enabled=true WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID); err != nil {
		t.Fatal(err)
	}
	var withdrawnUnknown apikey.ErrDebitOutcomeUnknown
	if fmt.Sprintf("%T", withdrawnErr) != fmt.Sprintf("%T", expiredErr) || !errors.As(withdrawnErr, &withdrawnUnknown) || withdrawn.State != expired.State || withdrawn.Outcome != expired.Outcome || withdrawn.Result != nil || withdrawn.Quota != nil || (withdrawn.Fingerprint == [32]byte{}) != (expired.Fingerprint == [32]byte{}) || (withdrawn.Original == identity.RecoveryQuery{}) != (expired.Original == identity.RecoveryQuery{}) {
		t.Fatalf("expired retained revision (%T state %v outcome %v) is distinguishable from a withdrawn configuration (%T state %v outcome %v)", expiredErr, expired.State, expired.Outcome, withdrawnErr, withdrawn.State, withdrawn.Outcome)
	}
	if expiredReconciled := reconcileOf(expired); expiredReconciled != withdrawnReconciled {
		t.Fatalf("expired retained revision reconciles as %s, a withdrawn configuration as %s", expiredReconciled, withdrawnReconciled)
	}
	history, err = selected.ReconcileVerifyAndConsume(f.ctx, query)
	assertOriginal(t, history, err, false)
	assertNoDebit()
	var effectAfter []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2`, baselineTenant, string(request.AttemptID)).Scan(&effectAfter); err != nil || !bytes.Equal(effectBefore, effectAfter) {
		t.Fatal("migration/replay rewrote original committed effect", err)
	}
	currentUse := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: currentRecord.ConfigurationID, ConfigurationRevision: currentRecord.ConfigurationRevision, Candidate: currentRecord.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	if out, err := selected.VerifyAndConsume(f.ctx, currentUse); err != nil || out.Result == nil || !out.Result.ValidUntil.After(until) {
		t.Fatal("retained cutoff disabled or shortened the current active revision", err)
	}
	t.Log("actual current+retained migration, immutable original replay/debit, stale-service/disabled/expired denial and current-only issuance passed")
}
