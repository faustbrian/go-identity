//go:build integration

package apikeyvalkey_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeyvalkey "github.com/faustbrian/go-identity/apikey/valkey"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestRealValkeyWarmUserProjectionPreservesPhysicalExpiryAndNextNativeDebit(t *testing.T) {
	cache, source, request, key := physicalExpiryFixture(t)
	control := openValkeyControl(t)
	t.Cleanup(func() { control.integer(t, "DEL", key) })

	// The application clock makes the original source window end shortly in
	// real time. Only the owned server's normal expiry clock removes the value.
	source.mu.Lock()
	source.now = time.Now().UTC().Truncate(time.Microsecond).Add(-16 * time.Second)
	source.mu.Unlock()
	first, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || first.Validate() != nil || first.Result == nil || first.Quota == nil || first.Quota.Remaining != 9 {
		t.Fatal("initial USER projection lost its source result or debit", err)
	}
	originalDeadline := first.Result.ValidUntil
	if got := control.integer(t, "PEXPIRETIME", key); got != originalDeadline.UnixMilli() {
		t.Fatal("initial projection did not retain the original absolute physical expiry")
	}
	coldCiphertext := control.projectionDigest(t, key)

	source.mu.Lock()
	source.now = source.now.Add(5 * time.Second)
	source.mu.Unlock()
	warm, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || warm.Validate() != nil || warm.Result == nil || warm.Quota == nil || warm.Quota.Remaining != 8 {
		t.Fatal("warm USER attempt lost its current native result or debit", err)
	}
	if warm.Result.ValidUntil != originalDeadline || !warm.Result.VerifiedAt.After(first.Result.VerifiedAt) || warm.AttemptID == first.AttemptID {
		t.Fatal("warm USER projection renewed authority or reused the old source attempt")
	}
	if source.calls != 2 || source.observations != 2 {
		t.Fatal("warm USER attempt did not invoke exactly one verifier and current authority read")
	}
	if got := control.integer(t, "PEXPIRETIME", key); got != originalDeadline.UnixMilli() {
		t.Fatal("warm republication renewed the physical expiry")
	}
	if control.projectionDigest(t, key) == coldCiphertext {
		t.Fatal("warm attempt did not physically republish its projection")
	}

	expiryLimit := time.NewTimer(3 * time.Second)
	defer expiryLimit.Stop()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for control.integer(t, "EXISTS", key) != 0 {
		select {
		case <-poll.C:
		case <-expiryLimit.C:
			t.Fatal("original projection survived its physical absolute expiry")
		case <-t.Context().Done():
			t.Fatal("physical expiry observation cancelled")
		}
	}
	if got := control.integer(t, "PEXPIRETIME", key); got != -2 {
		t.Fatal("expired projection was not physically removed")
	}

	source.mu.Lock()
	source.now = originalDeadline.Add(time.Millisecond)
	source.mu.Unlock()
	next, err := cache.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || next.Validate() != nil || next.Result == nil || next.Quota == nil || next.Quota.Remaining != 7 {
		t.Fatal("post-expiry native attempt lost its source result or debit", err)
	}
	if source.calls != 3 || source.observations != 3 || next.AttemptID == warm.AttemptID || !next.Result.VerifiedAt.After(originalDeadline) || !next.Result.ValidUntil.After(originalDeadline) {
		t.Fatal("post-expiry attempt skipped current source authority or reused expired authority")
	}
	if got := control.integer(t, "PEXPIRETIME", key); got != next.Result.ValidUntil.UnixMilli() {
		t.Fatal("fresh native result did not publish its own original absolute expiry")
	}
}

// Reuse the independent public source contract and the same selected TLS
// composition, retaining only this fixture's namespace key for exact addressing.
func physicalExpiryFixture(t *testing.T) (*apikeyvalkey.Cache, *projectionSource, apikey.AtomicVerificationRequest, string) {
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
	source := &projectionSource{configuration: configuration, now: time.Now().UTC().Truncate(time.Microsecond), remaining: 10, attempts: make(map[apikey.VerificationAttemptID]apikey.AtomicVerificationResult)}
	source.createdAt, source.expiresAt = source.now.Add(-time.Hour), source.now.Add(24*time.Hour)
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
	trust, err := os.ReadFile(os.Getenv("APIKEY_VALKEY_CA_FILE"))
	if err != nil {
		t.Fatal("explicit owned Valkey TLS trust required")
	}
	password, err := os.ReadFile(os.Getenv("APIKEY_VALKEY_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit owned Valkey authentication required")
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
	namespace := "physical-expiry-" + string(id)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cache, err := apikeyvalkey.New(ctx, apikeyvalkey.Config{
		Profile: "positive-projection", Topology: "standalone", Endpoint: os.Getenv("APIKEY_VALKEY_ENDPOINT"), Username: "default",
		Password: passwordSecret, NamespaceKey: namespaceSecret, TrustPEM: trust,
		MaximumDuration: time.Second, CacheTimeout: 100 * time.Millisecond, MaximumConcurrent: 4, MaximumPayloadBytes: 65536,
	}, apikey.PositiveProjectionConfig{
		Configuration: configuration, TenantID: "tenant-a", Store: source, Verifier: source, Authority: source,
		Crypto: crypto, Clock: source, Namespace: namespace, DeploymentEpoch: 1, KeyReference: "projection-v1",
		MaximumDuration: time.Second, MaximumBytes: 65536,
	})
	if err != nil {
		t.Fatal("real TLS Valkey USER projection composition failed", err)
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

// Read one numeric reply using the existing authenticated owned-server control
// connection. No scan, monitor, credential, ciphertext or stable ID is emitted.
func (c *valkeyControl) integer(t *testing.T, args ...string) int64 {
	t.Helper()
	c.write(t, args...)
	line, err := c.reader.ReadSlice('\n')
	if err != nil || len(line) < 4 || len(line) > 32 || line[0] != ':' || line[len(line)-2] != '\r' {
		t.Fatal("owned TLS numeric control reply failed")
	}
	value, err := strconv.ParseInt(string(line[1:len(line)-2]), 10, 64)
	if err != nil {
		t.Fatal("owned TLS numeric control reply invalid")
	}
	return value
}

func (c *valkeyControl) projectionDigest(t *testing.T, key string) [32]byte {
	t.Helper()
	c.write(t, "GETRANGE", key, "0", "65536")
	line, err := c.reader.ReadSlice('\n')
	if err != nil || len(line) < 4 || len(line) > 32 || line[0] != '$' || line[len(line)-2] != '\r' {
		t.Fatal("owned TLS projection reply failed")
	}
	size, err := strconv.Atoi(string(line[1 : len(line)-2]))
	if err != nil || size < 1 || size > 65536 {
		t.Fatal("owned TLS projection length invalid")
	}
	value := make([]byte, size+2)
	defer clear(value)
	if _, err := io.ReadFull(c.reader, value); err != nil || value[size] != '\r' || value[size+1] != '\n' {
		t.Fatal("owned TLS projection body failed")
	}
	return sha256.Sum256(value[:size])
}

func (c *valkeyControl) write(t *testing.T, args ...string) {
	t.Helper()
	if c.raw.SetDeadline(time.Now().Add(time.Second)) != nil {
		t.Fatal("owned TLS control deadline failed")
	}
	if _, err := fmt.Fprintf(c.tls, "*%d\r\n", len(args)); err != nil {
		t.Fatal("owned TLS control write failed")
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(c.tls, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			t.Fatal("owned TLS control argument failed")
		}
	}
}
