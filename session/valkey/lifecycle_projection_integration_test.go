//go:build integration

package sessionvalkey_test

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	cache "github.com/faustbrian/go-identity/session/valkey"
)

func TestNativeTLSLifecycleProjectionExactRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool, primary, codec, request, clock, key, _ := primaryFixture(t, ctx)
	ca, err := os.ReadFile(os.Getenv("SESSION_VALKEY_CA_FILE"))
	if err != nil {
		t.Fatal("explicit disposable TLS CA required")
	}
	credential, err := os.ReadFile(os.Getenv("SESSION_VALKEY_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit disposable fixture credential required")
	}
	defer clear(credential)
	// The fixture file is one openssl-generated text line. The launcher's
	// shell substitution passes Valkey the line without its ending newline.
	password, err := cache.NewSecret(bytes.TrimSuffix(credential, []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	namespaceKey, err := cache.NewSecret(bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config := cache.Config{Profile: "positive-cache", Topology: "standalone", Endpoint: os.Getenv("SESSION_VALKEY_ENDPOINT"),
		Username: "default", Password: password, Namespace: "lifecycle-projection-retry", NamespaceKey: namespaceKey,
		TrustPEM: ca, DeploymentEpoch: 1, LookupKeys: []session.DigestKey{key}, MaximumDuration: 2 * time.Second,
		CacheTimeout: 350 * time.Millisecond, MaximumConcurrent: 2, MaximumScopes: 4, MaximumPayloadBytes: 32768}
	selected, err := cache.New(ctx, config, codec, clock)
	if err != nil {
		t.Fatal("construct the native TLS cache", err)
	}
	defer selected.Close()
	projection, err := selected.LifecycleProjectionDigest()
	if err != nil || projection == ([32]byte{}) {
		t.Fatal("identify the configured live projection", err)
	}
	positive, err := selected.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal("cache a real original primary admission", err)
	}
	checkpoint, err := selected.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := positive.Session.Bindings()
	if err != nil || exact.TenantID != request.TenantID {
		t.Fatal("select the exact original session", err)
	}
	if tag, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`,
		string(exact.TenantID), exact.SessionID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("withdraw the exact session in the disposable primary", err)
	}
	if got, err := primary.Get(ctx, request); err != nil || got.Authenticated {
		t.Fatal("primary still grants the retired session", err)
	}
	if got, err := selected.Get(ctx, request); err != nil || !got.Authenticated || !got.ValidUntil().Equal(positive.ValidUntil()) {
		t.Fatal("fixture must actually contain the unrenewed cached admission before invalidation", err)
	}
	if err := selected.Invalidate(ctx, request.TenantID, exact.SessionID); err != nil {
		t.Fatal("invalidate the exact session on real Valkey", err)
	}
	// Treat the first successful effect as if the caller had lost its reply.
	// A reconstructed consumer sees the same projection and can safely repeat.
	rebuilt, err := cache.New(ctx, config, codec, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer rebuilt.Close()
	if got, err := rebuilt.LifecycleProjectionDigest(); err != nil || got != projection {
		t.Fatal("reconstructed cache lost the exact projection identity", err)
	}
	if err := rebuilt.Invalidate(ctx, request.TenantID, exact.SessionID); err != nil {
		t.Fatal("repeat the exact cache effect after reconstruction", err)
	}
	if filled, err := selected.Fill(ctx, checkpoint, positive); err != nil || filled {
		t.Fatal("the stale in-flight fill won after confirmed invalidation", err)
	}
	if got, err := rebuilt.Get(ctx, request); err != nil || got.Authenticated {
		t.Fatal("retry restored the revoked session's cached authority", err)
	}
}
