//go:build integration

package apikeyvalkey_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeyvalkey "github.com/faustbrian/go-identity/apikey/valkey"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// The decorator schedules one deterministic interleaving at the public source
// boundary. It retains the existing independent contract owner's receipt, then
// revokes before the cache can request current authority. No timing or goroutine
// is needed, and this is not a substitute for native credential/SQL acceptance.
type revokeAfterSourceReturn struct {
	*projectionSource
	revokeAttempt        apikey.VerificationAttemptID
	returned             apikey.AtomicVerificationResult
	observationsAtReturn int
	interleaved          bool
}

func (s *revokeAfterSourceReturn) VerifyAndConsume(ctx context.Context, request apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	out, err := s.projectionSource.VerifyAndConsume(ctx, request)
	if request.AttemptID == s.revokeAttempt && err == nil && out.Result != nil {
		s.mu.Lock()
		s.returned, s.observationsAtReturn = out, s.observations
		s.revoked, s.interleaved = true, true
		s.mu.Unlock()
	}
	return out, err
}

func TestRealValkeyWarmRevocationBetweenSourceAndAuthority(t *testing.T) {
	cache, source, request, key := revocationRaceFixture(t)
	control := openValkeyControl(t)
	t.Cleanup(func() { control.integer(t, "DEL", key) })

	cold, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || cold.Validate() != nil || cold.Result == nil || cold.Quota == nil || cold.Quota.Remaining != 9 {
		t.Fatal("race fixture did not publish its genuine source positive", err)
	}
	expiry := control.integer(t, "PEXPIRETIME", key)
	if control.integer(t, "EXISTS", key) != 1 || expiry != cold.Result.ValidUntil.UnixMilli() {
		t.Fatal("race requires the actual warm entry at its original physical expiry")
	}
	ciphertext := control.projectionDigest(t, key)

	racing := projectionAttempt(t, request)
	source.mu.Lock()
	source.now = source.now.Add(time.Second)
	source.revokeAttempt = racing.AttemptID
	source.mu.Unlock()
	denied, err := cache.VerifyAndConsume(t.Context(), racing)
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || denied.Validate() != nil {
		t.Fatal("warm cached positive survived revocation after source return", err)
	}
	source.mu.Lock()
	committed := source.returned
	interleaved := source.interleaved
	observationsAtReturn := source.observationsAtReturn
	calls, observations, remaining := source.calls, source.observations, source.remaining
	source.mu.Unlock()
	if !interleaved || observationsAtReturn != 1 || calls != 2 || observations != 2 || committed.Result == nil || committed.Quota == nil || remaining != 8 {
		t.Fatal("race did not occur between exactly one successful source debit and current-authority read")
	}
	if denied.AttemptID != racing.AttemptID || denied.AttemptID != committed.AttemptID || denied.Fingerprint != committed.Fingerprint || denied.Original != committed.Original || denied.Outcome != identity.CommitOutcomeCommitted || denied.State != apikey.VerificationAttemptDebited || denied.Quota == nil || *denied.Quota != *committed.Quota || denied.Quota.Remaining != 8 {
		t.Fatal("authority denial obscured the original known debit/recovery identity")
	}
	assertUnpublished := func() {
		t.Helper()
		if control.integer(t, "EXISTS", key) != 1 || control.integer(t, "PEXPIRETIME", key) != expiry || control.projectionDigest(t, key) != ciphertext {
			t.Fatal("raced authority denial republished or renewed positive metadata")
		}
	}
	assertUnpublished()

	// This is an original historical inquiry, not authentication. Its source
	// receipt must stay recoverable without another verification/debit/publication.
	query := apikey.VerificationReconcileQuery{AttemptID: denied.AttemptID, TenantID: request.TenantID, Fingerprint: denied.Fingerprint, Original: denied.Original}
	recovered, err := cache.ReconcileVerifyAndConsume(t.Context(), query)
	if err != nil || recovered.AttemptID != denied.AttemptID || recovered.Fingerprint != denied.Fingerprint || recovered.Original != denied.Original || recovered.Outcome != denied.Outcome || recovered.State != denied.State || recovered.Quota == nil || *recovered.Quota != *denied.Quota {
		t.Fatal("raced known debit lost original source reconciliation", err)
	}
	source.mu.Lock()
	calls, observations, remaining = source.calls, source.observations, source.remaining
	reconciliations := source.reconciliations
	source.mu.Unlock()
	if calls != 2 || observations != 2 || remaining != 8 || reconciliations != 1 {
		t.Fatal("raced original reconciliation repeated verification, authority observation or debit")
	}
	assertUnpublished()
}

// Dedicated constructor keeps the existing shared fixtures unchanged. Its
// source, TLS profile and exact-address wire match physicalExpiryFixture; only
// the injected verifier decorator introduces the interleaving under test.
func revocationRaceFixture(t *testing.T) (*apikeyvalkey.Cache, *revokeAfterSourceReturn, apikey.AtomicVerificationRequest, string) {
	t.Helper()
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: "automation", Revision: 1, State: apikey.ConfigurationActive,
		Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow, MaximumLifetime: 90 * 24 * time.Hour,
		MaximumRead: time.Second, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second,
		Quota: apikey.QuotaTokenBucket, TokenBucket: apikey.TokenBucketPolicy{Capacity: 10, RefillAmount: 1, RefillInterval: time.Hour}, Cache: apikey.CacheDisabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	owner := &projectionSource{configuration: configuration, now: now, createdAt: now.Add(-time.Hour), expiresAt: now.Add(24 * time.Hour), remaining: 10, attempts: make(map[apikey.VerificationAttemptID]apikey.AtomicVerificationResult)}
	source := &revokeAfterSourceReturn{projectionSource: owner}
	var wrapping, namespaceKey [32]byte
	if _, err := rand.Read(wrapping[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(namespaceKey[:]); err != nil {
		t.Fatal(err)
	}
	defer clear(namespaceKey[:])
	provider, err := keyring.New(map[string][]byte{"projection-v1": wrapping[:]})
	clear(wrapping[:])
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	namespaceSecret, err := apikeyvalkey.NewSecret(namespaceKey[:])
	if err != nil {
		t.Fatal(err)
	}
	trust, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("explicit owned TLS trust required")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit owned TLS authentication required")
	}
	passwordSecret, err := apikeyvalkey.NewSecret(password)
	clear(password)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	namespace := "revocation-race-" + string(id)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cache, err := apikeyvalkey.New(ctx, apikeyvalkey.Config{
		Profile: "positive-projection", Topology: "standalone", Endpoint: os.Getenv("VALKEY_TLS_ENDPOINT"), Username: "default",
		Password: passwordSecret, NamespaceKey: namespaceSecret, TrustPEM: trust,
		MaximumDuration: time.Second, CacheTimeout: 100 * time.Millisecond, MaximumConcurrent: 4, MaximumPayloadBytes: 65536,
	}, apikey.PositiveProjectionConfig{
		Configuration: configuration, TenantID: "tenant-a", Store: owner, Verifier: source, Authority: owner,
		Crypto: crypto, Clock: owner, Namespace: namespace, DeploymentEpoch: 1, KeyReference: "projection-v1",
		MaximumDuration: time.Second, MaximumBytes: 65536,
	})
	if err != nil {
		t.Fatal("real TLS race fixture composition", err)
	}
	t.Cleanup(cache.Close)
	secret, err := apikey.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	lookup := apikey.PositiveProjectionLookup{
		TenantID: "tenant-a", ConfigurationID: "automation", ConfigurationRevision: 1, KeyID: "key-a", KeyAuthorityVersion: 2,
		OwnerID: "user-a", OwnerVersion: 2, ConfigurationAuthorityVersion: 7, GlobalVersion: 1, TenantVersion: 1,
		UserVersion: 3, AuthorizationVersion: 1, PolicyVersion: 4,
	}
	type lookupWire apikey.PositiveProjectionLookup
	wire, err := json.Marshal(struct {
		Namespace string
		Epoch     uint64
		Lookup    lookupWire
	}{namespace, 1, lookupWire(lookup)})
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, namespaceKey[:])
	_, _ = mac.Write(wire)
	key := "identity:apikey:p:v1:" + hex.EncodeToString(mac.Sum(nil))
	request := apikey.AtomicVerificationRequest{TenantID: "tenant-a", ConfigurationID: "automation", ConfigurationRevision: 1, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 1}
	return cache, source, request, key
}
