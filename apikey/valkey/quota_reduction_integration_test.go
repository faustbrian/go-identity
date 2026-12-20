//go:build integration

package apikeyvalkey_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

func TestRealValkeyQuotaReductionCannotRestoreOldAllowanceOrAuthority(t *testing.T) {
	cache, source, request, key := physicalExpiryFixture(t)
	control := openValkeyControl(t)
	t.Cleanup(func() { control.integer(t, "DEL", key) })
	originalRequest := projectionAttempt(t, request)
	original, err := cache.VerifyAndConsume(t.Context(), originalRequest)
	if err != nil || original.Result == nil || original.Quota == nil || original.Quota.Capacity != 10 || original.Quota.Remaining != 9 {
		t.Fatal("cold projection lost original source quota", err)
	}
	originalExpiry := control.integer(t, "PEXPIRETIME", key)
	if originalExpiry != original.Result.ValidUntil.UnixMilli() {
		t.Fatal("original physical expiry differs from authoritative deadline")
	}
	source.mu.Lock()
	source.now = source.now.Add(time.Second)
	source.mu.Unlock()
	warm, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || warm.Result == nil || warm.Quota == nil || warm.Quota.Remaining != 8 || warm.Result.ValidUntil != original.Result.ValidUntil || source.calls != 2 {
		t.Fatal("warm attempt skipped its source or renewed original authority", err)
	}
	// The independent source owns this transition. No invalidation, allowance
	// mutation or replacement validity source is delivered to the cache.
	source.mu.Lock()
	source.quotaCapacity = 2
	source.quotaEpoch++
	source.remaining = 2
	source.mu.Unlock()
	if control.integer(t, "PEXPIRETIME", key) != originalExpiry {
		t.Fatal("source quota transition changed original cache expiry")
	}
	old, err := cache.VerifyAndConsume(t.Context(), originalRequest)
	if !errors.Is(err, apikey.ErrDenied) || old.Result != nil || old.Quota == nil || *old.Quota != *original.Quota || source.calls != 3 {
		t.Fatal("old attempt became fresh authority after quota epoch changed", err)
	}
	freshRequest := projectionAttempt(t, request)
	fresh, err := cache.VerifyAndConsume(t.Context(), freshRequest)
	if err != nil || fresh.Result == nil || fresh.Quota == nil || fresh.Quota.Capacity != 2 || fresh.Quota.Remaining != 1 || source.calls != 4 {
		t.Fatal("new attempt restored configured or cached allowance", err)
	}
	if control.integer(t, "PEXPIRETIME", key) != originalExpiry {
		t.Fatal("new quota epoch renewed the old physical entry")
	}
	replay, err := cache.VerifyAndConsume(t.Context(), freshRequest)
	if err != nil || replay.Quota == nil || *replay.Quota != *fresh.Quota || source.calls != 5 || source.remaining != 1 {
		t.Fatal("matching source retry re-debited reduced quota", err)
	}
	source.mu.Lock()
	source.now = source.now.Add(time.Second)
	source.mu.Unlock()
	last, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || last.Result == nil || last.Quota == nil || last.Quota.Capacity != 2 || last.Quota.Remaining != 0 || last.Result.ValidUntil.After(fresh.Result.ValidUntil) || source.calls != 6 {
		t.Fatal("warm new epoch skipped current quota or renewed its deadline", err)
	}
	denied, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || source.calls != 7 || source.remaining != 0 {
		t.Fatal("old positive granted authority after reduced source exhaustion", err)
	}
	if control.integer(t, "PEXPIRETIME", key) != originalExpiry {
		t.Fatal("source denial extended or removed the original physical entry")
	}
	if source.configuration.Spec().TokenBucket.Capacity != 10 {
		t.Fatal("test changed immutable configuration instead of source-owned per-key policy")
	}
}
