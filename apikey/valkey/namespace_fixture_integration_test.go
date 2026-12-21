//go:build integration

package apikeyvalkey_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
	valkey "github.com/valkey-io/valkey-go"
)

// This direct-client consumer owns ordinary synthetic keys, not private adapter
// addresses or cached authorization state. Run only through the task-owned TLS
// Valkey testenv lease; no PostgreSQL or native credential fixture is needed.
func TestPublishedNamespaceFixtureDeletesOnlyTrackedValkeyKeys(t *testing.T) {
	client := namespaceFixtureClient(t)
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	var independentKey string
	independentNamespace, err := identitytest.NewValkeyNamespaceFixture(t, 2*time.Second, func(ctx context.Context, _ string) error {
		if independentKey == "" {
			return nil
		}
		if err := client.Do(ctx, client.B().Arbitrary("DEL").Args(independentKey).Build()).Error(); err != nil {
			return err
		}
		remaining, err := client.Do(ctx, client.B().Exists().Key(independentKey).Build()).AsInt64()
		if err != nil || remaining != 0 {
			return errors.New("independent fixture cleanup did not remove its exact key")
		}
		return nil
	})
	if err != nil {
		t.Fatal("independent namespace fixture could not be allocated")
	}
	independentKey = independentNamespace + ":synthetic-sentinel"
	if err := client.Do(ctx, client.B().Arbitrary("SET").Args(independentKey, "synthetic-independent-value").Build()).Error(); err != nil {
		t.Fatal("independent synthetic key was not persisted")
	}

	var ownedNamespace string
	var ownedKeys []string
	cleanupCalls := 0
	t.Run("owned namespace", func(t *testing.T) {
		namespace, err := identitytest.NewValkeyNamespaceFixture(t, 2*time.Second, func(ctx context.Context, namespace string) error {
			cleanupCalls++
			if namespace != ownedNamespace || ctx.Err() != nil {
				return errors.New("cleanup did not retain the exact namespace and independent context")
			}
			for _, key := range ownedKeys {
				if err := client.Do(ctx, client.B().Arbitrary("DEL").Args(key).Build()).Error(); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil || namespace == independentNamespace {
			t.Fatal("owned namespace fixture was not independent")
		}
		ownedNamespace = namespace
		for _, suffix := range []string{":synthetic-first", ":synthetic-second"} {
			key := namespace + suffix
			// Track before the fallible write so even an ambiguous response leaves
			// the exact attempted key in this test's bounded cleanup collection.
			ownedKeys = append(ownedKeys, key)
			if err := client.Do(ctx, client.B().Arbitrary("SET").Args(key, "synthetic-owned-value").Build()).Error(); err != nil {
				t.Fatal("owned synthetic key was not persisted")
			}
			value, err := client.Do(ctx, client.B().Arbitrary("GET").Args(key).Build()).ToString()
			if err != nil || value != "synthetic-owned-value" {
				t.Fatal("owned key was not observable before cleanup")
			}
		}
	})
	if cleanupCalls != 1 || len(ownedKeys) != 2 {
		t.Fatal("owner cleanup did not execute exactly once for the seeded fixture")
	}
	for _, key := range ownedKeys {
		remaining, err := client.Do(ctx, client.B().Exists().Key(key).Build()).AsInt64()
		if err != nil || remaining != 0 {
			t.Fatal("owner cleanup left an exact tracked key in Valkey")
		}
	}
	value, err := client.Do(ctx, client.B().Arbitrary("GET").Args(independentKey).Build()).ToString()
	if err != nil || value != "synthetic-independent-value" {
		t.Fatal("cleanup changed the independent fixture's retained data")
	}
}

func namespaceFixtureClient(t *testing.T) valkey.Client {
	t.Helper()
	address := os.Getenv("VALKEY_TLS_ADDRESS")
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() || port == "" || os.Getenv("VALKEY_TLS_SERVER_NAME") != "localhost" {
		t.Fatal("task-owned loopback TLS Valkey lease required")
	}
	trust, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("task-owned fixture CA required")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		t.Fatal("task-owned fixture CA invalid")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("task-owned fixture authentication required")
	}
	defer clear(password)
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{address}, Username: "default", Password: string(password),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots},
		Dialer:    net.Dialer{Timeout: time.Second}, ConnWriteTimeout: time.Second,
		ForceSingleClient: true, DisableCache: true, DisableRetry: true, DisableAutoPipelining: true,
	})
	if err != nil {
		t.Fatal("task-owned fixture client unavailable")
	}
	return client
}
