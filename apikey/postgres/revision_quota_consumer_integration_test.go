//go:build integration

package postgres_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// Within the retained lease an owner reduces a retained key's quota capacity:
// the key keeps its revision and cutoff, the native balance clamps to the new
// ceiling and later debits at the retained revision use it. After the cutoff a
// new reduction is a definite refusal that changes nothing.
func TestRetainedRevisionQuotaReductionWithinLease(t *testing.T) {
	f := setupNativeConsumer(t)
	installQuota(t, f)
	c := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 5, RefillAmount: 1, RefillInterval: time.Hour})
	old, record, verification := quotaKey(t, f, c)
	sibling, _ := issueReviewRevisionKey(t, f, old, "retained-quota-sibling")
	cutoff := time.Now().UTC().Add(4 * time.Second).Truncate(time.Microsecond)
	selected, current := adoptRevisionUntil(t, f, c, apikey.ConfigurationVerifyOnly, cutoff)
	retained := current.RetainedRevision.Configuration.Spec()
	if record.ConfigurationRevision != retained.Revision || verification.ConfigurationRevision != retained.Revision {
		t.Fatal("the quota key is not at the retained revision")
	}
	until, enabled, epoch := retainedChild(t, f, retained.ID)
	verification.AttemptID, verification.DebitAmount = apikey.VerificationAttemptID(commandID(t)), 2
	if out, err := selected.VerifyAndConsume(f.ctx, verification); err != nil || out.Quota == nil || out.Quota.Remaining != 3 {
		t.Fatal("retained debit before the reduction", err)
	}
	request := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "retained-quota-reduction"), KeyID: record.ID, ExpectedVersion: record.Version, Name: record.Name, Permissions: slices.Clone(record.Grant), QuotaCapacity: new(uint64(2)), Network: "192.0.2.44"}
	reduced, err := selected.Update(f.ctx, request)
	if err != nil || reduced.Record == nil || reduced.Quota == nil || reduced.Quota.Capacity != 2 || reduced.Quota.Remaining != 2 || reduced.Record.ConfigurationRevision != retained.Revision || reduced.Record.Version != record.Version+1 || !reduced.Record.ExpiresAt.Equal(record.ExpiresAt) {
		t.Fatal("a retained key's quota was not reduced under its own revision", err)
	}
	if u, e, ep := retainedChild(t, f, retained.ID); !u.Equal(until) || e != enabled || ep != epoch {
		t.Fatal("a retained quota reduction rewrote the retained row")
	}
	verification.AttemptID, verification.DebitAmount = apikey.VerificationAttemptID(commandID(t)), 2
	if out, err := selected.VerifyAndConsume(f.ctx, verification); err != nil || out.Quota == nil || out.Quota.Capacity != 2 || out.Quota.Remaining != 0 {
		t.Fatal("a retained debit did not use the reduced ceiling", err)
	}
	waitPast(t, cutoff)
	if again, err := selected.Update(f.ctx, request); err != nil || again.Quota == nil || again.Quota.Capacity != 2 || again.Receipt.Binding != reduced.Receipt.Binding {
		t.Fatal("the retry of a committed retained reduction lost its original result after the cutoff", err)
	}
	late := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "retained-quota-after-cutoff"), KeyID: sibling.ID, ExpectedVersion: sibling.Version, Name: sibling.Name, Permissions: slices.Clone(sibling.Grant), QuotaCapacity: new(uint64(1)), Network: "192.0.2.44"}
	out, err := selected.Update(f.ctx, late)
	var unknown identity.UnknownCommitError
	if !errors.Is(err, apikey.ErrDenied) || errors.As(err, &unknown) || out.Record != nil || out.Quota != nil {
		t.Fatalf("a retained quota reduction after the cutoff was not a definite refusal: error_type=%T", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, sibling.ID, apikey.KeyActive, sibling.Version, sibling.AuthorityVersion)
}
