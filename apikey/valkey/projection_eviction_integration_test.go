//go:build integration

package apikeyvalkey_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestRealValkeyUserProjectionEvictionRepublishesOnlyCurrentSourceResult(t *testing.T) {
	cache, source, request, key := physicalExpiryFixture(t)
	control := openValkeyControl(t)
	t.Cleanup(func() { control.integer(t, "DEL", key) })

	assertPositive := func(out apikey.AtomicVerificationResult, attempt apikey.AtomicVerificationRequest, remaining uint64) {
		t.Helper()
		if out.Validate() != nil || out.AttemptID != attempt.AttemptID || out.State != apikey.VerificationAttemptDebited || out.Outcome != identity.CommitOutcomeCommitted || out.Result == nil || out.Quota == nil || out.Quota.Remaining != remaining {
			t.Fatal("eviction profile lost the supplied source attempt or its known debit")
		}
		if out.Result.ValidateAt(source.configuration, source.Now()) != nil || out.Result.Record.ID != "key-a" || out.Result.Owner.Spec().UserID != "user-a" || len(out.Result.Grant) != 2 || out.Result.Grant[0] != "invoice.read" || out.Result.Grant[1] != "invoice.write" {
			t.Fatal("eviction profile changed the current source principal or grant")
		}
	}
	assertSourceCalls := func(verifications, observations int) {
		t.Helper()
		source.mu.Lock()
		defer source.mu.Unlock()
		if source.calls != verifications || source.observations != observations {
			t.Fatal("eviction profile skipped or repeated source verification/current authority")
		}
	}
	advanceSourceClock := func() {
		t.Helper()
		source.mu.Lock()
		defer source.mu.Unlock()
		source.now = source.now.Add(time.Second)
	}
	assertProjection := func(result apikey.AtomicVerificationResult) {
		t.Helper()
		if control.integer(t, "EXISTS", key) != 1 || control.integer(t, "PEXPIRETIME", key) != result.Result.ValidUntil.UnixMilli() {
			t.Fatal("eviction recovery did not publish the source's original absolute deadline")
		}
	}
	evictProjection := func() {
		t.Helper()
		// Remove only this task's exact projection. A global FLUSH or server
		// restart would also destroy unrelated fixtures and is unnecessary.
		if control.integer(t, "DEL", key) != 1 || control.integer(t, "EXISTS", key) != 0 {
			t.Fatal("owned USER projection was not physically evicted")
		}
	}

	coldRequest := projectionAttempt(t, request)
	cold, err := cache.VerifyAndConsume(t.Context(), coldRequest)
	if err != nil {
		t.Fatal("initial projection verification failed", err)
	}
	assertPositive(cold, coldRequest, 9)
	assertProjection(cold)

	advanceSourceClock()
	warmRequest := projectionAttempt(t, request)
	warm, err := cache.VerifyAndConsume(t.Context(), warmRequest)
	if err != nil {
		t.Fatal("warm projection verification failed", err)
	}
	assertPositive(warm, warmRequest, 8)
	if warm.Result.ValidUntil != cold.Result.ValidUntil {
		t.Fatal("warm projection renewed the original positive deadline")
	}
	assertSourceCalls(2, 2)
	assertProjection(warm)
	evictProjection()

	advanceSourceClock()
	recoveryRequest := projectionAttempt(t, request)
	recovered, err := cache.VerifyAndConsume(t.Context(), recoveryRequest)
	if err != nil {
		t.Fatal("evicted projection did not recover from the current source", err)
	}
	assertPositive(recovered, recoveryRequest, 7)
	if !recovered.Result.ReadStartedAt.After(cold.Result.ReadStartedAt) || !recovered.Result.VerifiedAt.After(warm.Result.VerifiedAt) || !recovered.Result.ValidUntil.After(cold.Result.ValidUntil) || recovered.Fingerprint == warm.Fingerprint {
		t.Fatal("eviction recovery reused the discarded projection's authority or debit custody")
	}
	assertSourceCalls(3, 3)
	assertProjection(recovered)

	replayed, err := cache.VerifyAndConsume(t.Context(), recoveryRequest)
	if err != nil {
		t.Fatal("recovered attempt's original retry failed", err)
	}
	assertPositive(replayed, recoveryRequest, 7)
	if replayed.Fingerprint != recovered.Fingerprint || replayed.Original != recovered.Original || *replayed.Quota != *recovered.Quota || replayed.Result.ValidUntil != recovered.Result.ValidUntil {
		t.Fatal("recovered attempt replay changed original custody or consumed quota twice")
	}
	assertSourceCalls(4, 4)
	assertProjection(replayed)
	evictProjection()

	source.mu.Lock()
	source.revoked = true
	source.mu.Unlock()
	denied, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || denied.Quota != nil || denied.State != apikey.VerificationAttemptNotDebited {
		t.Fatal("eviction recovered a revoked principal or obscured source denial", err)
	}
	assertSourceCalls(5, 4)
	if control.integer(t, "EXISTS", key) != 0 {
		t.Fatal("source denial republished a positive projection after eviction")
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	if source.remaining != 7 {
		t.Fatal("revoked eviction recovery changed the source quota")
	}
}
