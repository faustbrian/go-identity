package identitytest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"
)

// ErrInvalidValkeyNamespaceFixture means the owner, positive cleanup timeout or
// explicit cleanup callback was absent or invalid. No namespace is returned and
// no cleanup is registered for invalid configuration.
var ErrInvalidValkeyNamespaceFixture = errors.New("identitytest: invalid Valkey namespace fixture configuration")

// NewValkeyNamespaceFixture allocates an independent synthetic namespace and
// registers cleanup with its owning test before returning. It generates no key,
// credential, connection or service. The namespace is an ordinary ASCII label,
// not a discoverable physical-key prefix or permission to delete anything.
// Import this helper only from tests. A missing owner, nonpositive timeout or
// nil callback returns ErrInvalidValkeyNamespaceFixture; an already canceled
// owner returns its context error.
//
// cleanup must remove only the consumer's explicitly tracked exact keys or its
// exclusively owned disposable service. It must not scan, reconstruct private
// adapter keys, clear shared state or treat adapter Close as key deletion. The
// consumer must stop all fixture writers before cleanup and must synchronize
// any captured key tracking. The helper cannot establish callback ownership or
// prove physical deletion.
//
// Cleanup receives the exact allocated namespace and a fresh background context
// bounded by the explicit positive cleanupTimeout, independent of the canceled
// test context. It runs synchronously once through testing's cleanup lifecycle,
// without retries. The callback must honor cancellation; no detached goroutine
// attempts to preempt an uncooperative callback. Choose a budget that fits the
// owning test's remaining process lifetime. Callback error, panic or context
// expiry fails the owning test with a fixed message, never callback diagnostics.
// The helper cancels its cleanup context on every return path.
func NewValkeyNamespaceFixture(owner testing.TB, cleanupTimeout time.Duration, cleanup func(context.Context, string) error) (string, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return "", ErrInvalidValkeyNamespaceFixture
	}
	owner.Helper()
	if cleanupTimeout <= 0 || cleanup == nil {
		return "", ErrInvalidValkeyNamespaceFixture
	}
	ownerContext := owner.Context()
	if ownerContext == nil {
		return "", ErrInvalidValkeyNamespaceFixture
	}
	if err := ownerContext.Err(); err != nil {
		return "", err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errors.New("identitytest: Valkey namespace generation failed")
	}
	namespace := "identitytest-valkey-" + hex.EncodeToString(nonce[:])
	owner.Cleanup(func() {
		cleanupValkeyNamespace(owner, cleanupTimeout, namespace, cleanup)
	})
	return namespace, nil
}

func cleanupValkeyNamespace(owner testing.TB, timeout time.Duration, namespace string, cleanup func(context.Context, string) error) {
	owner.Helper()
	//glippy:ignore context/no-background -- t.Cleanup runs after the test context is canceled; namespace removal is bounded by the finite cleanup timeout.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			owner.Errorf("identitytest: Valkey namespace cleanup failed")
		}
	}()
	if err := cleanup(ctx, namespace); err != nil || ctx.Err() != nil {
		owner.Errorf("identitytest: Valkey namespace cleanup failed")
	}
}
