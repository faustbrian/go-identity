//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// waitPast blocks until wall and database time are both after at.
func waitPast(t *testing.T, at time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(at) + 20*time.Millisecond)
	defer timer.Stop()
	<-timer.C
}

// ageRevisionKey moves one genuinely issued key's stored creation and expiry
// back by age. Modern issuance enforces a 24-hour minimum lifetime, so no real
// modern key can expire within a test; the key, owner and bytes stay genuine.
func ageRevisionKey(t *testing.T, f nativeConsumerFixture, record apikey.Record, age time.Duration) {
	t.Helper()
	wire := expiryStored(t, f, record.ID)
	for _, at := range []time.Time{record.CreatedAt, record.ExpiresAt} {
		before, err := json.Marshal(at.UTC())
		if err != nil {
			t.Fatal(err)
		}
		after, err := json.Marshal(at.UTC().Add(-age))
		if err != nil || bytes.Count(wire, before) != 1 {
			t.Fatal("stored key timestamp not found exactly once", err)
		}
		wire = bytes.Replace(wire, before, after, 1)
	}
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.keys SET record=$3 WHERE tenant_id=$1 AND key_id=$2`, baselineTenant, string(record.ID), wire)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("aging did not address one real key", err)
	}
}

// After adoption one configuration ID holds retained (R1) and current (R2)
// keys. Tenant-wide expiry must page past retained rows instead of stopping.
func TestRetainedRevisionDeleteExpiredSpansBothRevisions(t *testing.T) {
	f := setupNativeConsumer(t)
	c := expiryConfig(t, f)
	old, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	live := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	expired, _ := issueRevisionKeyAs(t, f, old, f.caller, "retained-expiring", live)
	retained, _ := issueRevisionKeyAs(t, f, old, f.caller, "retained-live", live)
	ageRevisionKey(t, f, expired, 49*time.Hour)
	selected, _ := adoptReviewRevision(t, f, c, apikey.ConfigurationVerifyOnly)
	current, _ := issueRevisionKeyAs(t, f, selected, f.caller, "current-live", live)
	out, err := selected.DeleteExpired(f.ctx, apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "retained-expiry-page"), Limit: 10})
	if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Deleted != 1 || out.NextCursor != "" {
		t.Fatalf("expiry stopped on a mixed-revision configuration: error_type=%T deleted=%d", err, out.Deleted)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, expired.ID, apikey.KeyRevoked, expired.Version+1, expired.AuthorityVersion+1)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, retained.ID, apikey.KeyActive, retained.Version, retained.AuthorityVersion)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, current.ID, apikey.KeyActive, current.Version, current.AuthorityVersion)
	if err := selected.CheckRevisionMigration(f.ctx, baselineTenant); err != nil {
		t.Fatal("expiry changed the installed retained revision", err)
	}
}

// A compromised retained key must stay revocable by an administrator for its
// whole life, including after the verification cutoff.
func TestRetainedRevisionAdministrativeRevocationAfterCutoff(t *testing.T) {
	f := setupNativeConsumer(t)
	target, targetID := f.register()
	policy := &administrativeRevocationPolicy{admin: f.user, target: targetID}
	config := metadataPolicy(t, f.config, metadataConsumerPolicy{base: policy})
	query := *config.Coordinator.QueryPolicy
	query.Authorization = config.Authorization
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &query, &query
	config.RequestKeys.Policy.Authorization = config.Authorization
	old, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	record := metadataIssue(t, f, old, target, "retained-administrative-target")
	sibling := metadataIssue(t, f, old, target, "retained-administrative-sibling")
	until := time.Now().UTC().Add(2 * time.Second).Truncate(time.Microsecond)
	selected, _ := adoptRevisionUntil(t, f, config, apikey.ConfigurationDeprecated, until)
	current := metadataIssue(t, f, selected, target, "current-administrative-sibling")
	waitPast(t, until)
	key, err := identity.NewIdempotencyKey([]byte("retained-administrative-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	r := apikey.AdministrativeRevocation{Authentication: f.caller, UserID: targetID, KeyID: record.ID, ExpectedVersion: record.Version, IdempotencyKey: key, Network: "192.0.2.44"}
	out, err := selected.RevokeForUser(f.ctx, r)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Binding.UserID != targetID {
		t.Fatalf("administrator could not revoke a retained key after cutoff: error_type=%T outcome=%d", err, out.Outcome)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, record.ID, apikey.KeyRevoked, record.Version+1, record.AuthorityVersion+1)
	again, err := selected.RevokeForUser(f.ctx, r)
	if err != nil || again.Binding != out.Binding || again.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact administrator retry lost the original retained revocation", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, record.ID, apikey.KeyRevoked, record.Version+1, record.AuthorityVersion+1)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, current.ID, apikey.KeyActive, current.Version, current.AuthorityVersion)
}

func quotaBalance(t *testing.T, f nativeConsumerFixture, request apikey.AtomicVerificationRequest) string {
	t.Helper()
	var balance string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT balance::text FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, request.ConfigurationID, string(request.Candidate)).Scan(&balance); err != nil {
		t.Fatal(err)
	}
	return balance
}

// A finite attempt debited just before the cutoff and retried after it keeps
// its original receipt and debit, returns no principal and is never debited
// again. A fresh attempt after the cutoff discloses nothing.
func TestRetainedRevisionFiniteRetryAcrossCutoffKeepsOriginalReceipt(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	installQuota(t, f)
	configuration := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 4, RefillAmount: 1, RefillInterval: time.Hour})
	_, _, request := quotaKey(t, f, configuration)
	until := time.Now().UTC().Add(3 * time.Second).Truncate(time.Microsecond)
	selected, _ := adoptRevisionUntil(t, f, configuration, apikey.ConfigurationVerifyOnly, until)
	original, err := selected.VerifyAndConsume(f.ctx, request)
	if err != nil || original.Result == nil || original.Quota == nil || original.State != apikey.VerificationAttemptDebited {
		t.Fatal("retained finite verification before cutoff", err)
	}
	debited := quotaBalance(t, f, request)
	waitPast(t, until)
	assertReceipt := func(label string, out apikey.AtomicVerificationResult, err error) {
		t.Helper()
		if !errors.Is(err, apikey.ErrDenied) || out.Validate() != nil || out.Outcome != identity.CommitOutcomeCommitted || out.State != apikey.VerificationAttemptDebited || out.Result != nil || out.Quota == nil || out.Quota.Remaining != original.Quota.Remaining || out.Fingerprint != original.Fingerprint || out.Original != original.Original {
			t.Errorf("%s lost the original debit receipt across the cutoff: error_type=%T outcome=%d state=%d principal=%t quota=%t", label, err, out.Outcome, out.State, out.Result != nil, out.Quota != nil)
		}
	}
	replay, err := selected.VerifyAndConsume(f.ctx, request)
	assertReceipt("retry after cutoff", replay, err)
	query := apikey.VerificationReconcileQuery{AttemptID: request.AttemptID, TenantID: baselineTenant, Fingerprint: original.Fingerprint, Original: original.Original}
	reconciled, err := selected.ReconcileVerifyAndConsume(f.ctx, query)
	assertReceipt("reconciliation after cutoff", reconciled, err)
	fresh := request
	fresh.AttemptID = apikey.VerificationAttemptID(commandID(t))
	out, err := selected.VerifyAndConsume(f.ctx, fresh)
	var unknown apikey.ErrDebitOutcomeUnknown
	if !errors.As(err, &unknown) || out.State != apikey.VerificationAttemptPossibleDebit || out.Outcome != identity.CommitOutcomeUnknown || out.Result != nil || out.Quota != nil {
		t.Fatalf("fresh attempt after cutoff disclosed an outcome: error_type=%T state=%d", err, out.State)
	}
	if quotaBalance(t, f, request) != debited {
		t.Fatal("retry across the cutoff debited the original bucket again")
	}
}

// Withdrawing the retained child or the parent configuration leaves an
// original attempt undisclosed: no receipt, debit claim, principal or quota.
func TestRetainedRevisionWithdrawnAuthorityDisclosesNoOriginal(t *testing.T) {
	for _, profile := range []struct {
		name           string
		finite, denied bool
	}{{"finite", true, false}, {"unlimited", false, false}, {"unlimited-denied", false, true}} {
		finite := profile.finite
		for _, withdrawal := range []struct{ name, sql string }{
			{"retained-child", `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`},
			{"parent-configuration", `UPDATE identity_api_keys.configurations SET enabled=false,authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`},
		} {
			t.Run(profile.name+"/"+withdrawal.name, func(t *testing.T) {
				f := setupCreationMetadataConsumer(t)
				configuration := f.config
				var request apikey.AtomicVerificationRequest
				if finite {
					installQuota(t, f)
					configuration = quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 4, RefillAmount: 1, RefillInterval: time.Hour})
					_, _, request = quotaKey(t, f, configuration)
				} else {
					old, err := apikeypg.NewService(f.pool, configuration)
					if err != nil {
						t.Fatal(err)
					}
					_, request = usageKey(t, f, old)
				}
				selected, _ := adoptReviewRevision(t, f, configuration, apikey.ConfigurationVerifyOnly)
				if profile.denied {
					// A permission the key lacks commits a denied original.
					request.RequiredPermissions = []string{"invoice.delete"}
				}
				original, err := selected.VerifyAndConsume(f.ctx, request)
				if profile.denied {
					if !errors.Is(err, apikey.ErrDenied) || original.Result != nil || original.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal("committed denied original before withdrawal", err)
					}
				} else if err != nil || original.Result == nil || original.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("retained verification before withdrawal", err)
				}
				balance := func() string {
					if !finite {
						return ""
					}
					return quotaBalance(t, f, request)
				}
				debited := balance()
				tag, err := f.pool.Raw().Exec(f.ctx, withdrawal.sql, baselineTenant, request.ConfigurationID)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("withdrawal did not address one real authority row", err)
				}
				assertUndisclosed := func(label string, out apikey.AtomicVerificationResult, err error) {
					t.Helper()
					var debit apikey.ErrDebitOutcomeUnknown
					var commit identity.UnknownCommitError
					shape := finite && errors.As(err, &debit) && debit.AttemptID == request.AttemptID && out.State == apikey.VerificationAttemptPossibleDebit ||
						!finite && errors.As(err, &commit) && commit.CommandID == identity.CommandID(request.AttemptID)
					if !shape || out.Validate() != nil || out.Outcome != identity.CommitOutcomeUnknown || out.Result != nil || out.Quota != nil {
						t.Errorf("%s disclosed the original under withdrawn authority: error_type=%T outcome=%d state=%d principal=%t quota=%t", label, err, out.Outcome, out.State, out.Result != nil, out.Quota != nil)
					}
				}
				replay, err := selected.VerifyAndConsume(f.ctx, request)
				assertUndisclosed("replay", replay, err)
				query := apikey.VerificationReconcileQuery{AttemptID: request.AttemptID, TenantID: baselineTenant, Fingerprint: original.Fingerprint, Original: original.Original}
				reconciled, err := selected.ReconcileVerifyAndConsume(f.ctx, query)
				assertUndisclosed("reconciliation", reconciled, err)
				if balance() != debited {
					t.Fatal("withdrawn replay changed the original bucket")
				}
			})
		}
	}
}

// A tenant provisioned directly at the current revision under a service that
// selects a retained revision has no retained row and never gets one. Its
// expiry purge must still run on current keys.
func TestRetainedRevisionDeleteExpiredTenantProvisionedAtCurrent(t *testing.T) {
	f := setupNativeConsumer(t)
	installRevisionMigration(t, f)
	c := retainedRevisionConfig(t, expiryConfig(t, f), apikey.ConfigurationVerifyOnly, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
	selected, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := selected.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	live := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	expired, _ := issueRevisionKeyAs(t, f, selected, f.caller, "current-expiring", live)
	kept, _ := issueRevisionKeyAs(t, f, selected, f.caller, "current-live", live)
	ageRevisionKey(t, f, expired, 49*time.Hour)
	out, err := selected.DeleteExpired(f.ctx, apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "current-tenant-expiry-page"), Limit: 10})
	if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Deleted != 1 || out.NextCursor != "" {
		t.Fatalf("expiry denied a tenant without a retained revision: error_type=%T deleted=%d", err, out.Deleted)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, expired.ID, apikey.KeyRevoked, expired.Version+1, expired.AuthorityVersion+1)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, kept.ID, apikey.KeyActive, kept.Version, kept.AuthorityVersion)
}

// Revoking a retained key needs current authority, not a verification lease,
// so a disabled retained row cannot keep a key alive.
func TestRetainedRevisionRevokeWithDisabledRetainedRow(t *testing.T) {
	f := setupCreationMetadataConsumer(t)
	old, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := usageKey(t, f, old)
	sibling, _ := issueReviewRevisionKey(t, f, old, "disabled-child-sibling")
	selected, _ := adoptReviewRevision(t, f, f.config, apikey.ConfigurationVerifyOnly)
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.retained_revision SET enabled=false WHERE tenant_id=$1 AND configuration_id=$2 AND enabled`, baselineTenant, target.ConfigurationID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retained row was not disabled", err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("retained-revoke-disabled-child"))
	revoke := apikey.Revocation{Authentication: f.caller, IdempotencyKey: key, KeyID: target.ID, ExpectedVersion: target.Version, Network: "192.0.2.31"}
	receipt, err := selected.Revoke(f.ctx, revoke)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatalf("revocation refused while the retained row is disabled: error_type=%T outcome=%d", err, receipt.Outcome)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, target.ID, apikey.KeyRevoked, target.Version+1, target.AuthorityVersion+1)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
	var enabled bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT enabled FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, target.ConfigurationID).Scan(&enabled); err != nil || enabled {
		t.Fatal("revocation re-enabled the retained row", err)
	}
}
