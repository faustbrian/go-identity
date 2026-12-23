//go:build integration

package apikeyvalkey_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	apikeyvalkey "github.com/faustbrian/go-identity/apikey/valkey"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestRealValkeyReplicaCannotEnterStandaloneProjectionProfile(t *testing.T) {
	primaryEndpoint := os.Getenv("VALKEY_TLS_ENDPOINT")
	replicaEndpoint := os.Getenv("VALKEY_TLS_REPLICA_ENDPOINT")
	primaryURL, primaryErr := url.Parse(primaryEndpoint)
	replicaURL, replicaErr := url.Parse(replicaEndpoint)
	if primaryErr != nil || replicaErr != nil || primaryURL.Scheme != "rediss" || replicaURL.Scheme != "rediss" || primaryURL.Hostname() != "localhost" || replicaURL.Hostname() != "localhost" || primaryURL.Host == replicaURL.Host {
		t.Fatal("distinct owned loopback TLS primary and replica endpoints required")
	}
	primaryControl := openValkeyControl(t)
	if primaryControl.infoField(t, "cluster", "cluster_enabled") != "0" || primaryControl.infoField(t, "replication", "role") != "master" {
		t.Fatal("standalone control is not an actual non-cluster primary")
	}

	// Retain the selected fixture's exact address so optional publication failure
	// cannot turn the warm-source-denial assertion into a cold-cache test.
	standalone, source, request, key := physicalExpiryFixture(t)
	t.Cleanup(func() { primaryControl.integer(t, "DEL", key) })
	if primaryControl.integer(t, "EXISTS", key) != 0 {
		t.Fatal("standalone control did not begin with a cold projection")
	}
	first, err := standalone.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || first.Validate() != nil || first.Result == nil || first.Quota == nil || first.Quota.Remaining != 9 || source.calls != 1 || source.observations != 1 {
		t.Fatal("standalone control lost its current source result or sole debit")
	}
	if primaryControl.integer(t, "EXISTS", key) != 1 || primaryControl.integer(t, "PEXPIRETIME", key) != first.Result.ValidUntil.UnixMilli() {
		t.Fatal("standalone control did not physically publish the source projection with its original expiry")
	}

	t.Run("actual-replica-rejects-standalone-admission", func(t *testing.T) {
		t.Setenv("VALKEY_TLS_ENDPOINT", replicaEndpoint)
		replicaControl := openValkeyControl(t)
		if replicaControl.infoField(t, "cluster", "cluster_enabled") != "0" || replicaControl.infoField(t, "replication", "role") != "slave" {
			t.Fatal("unsupported endpoint is not an actual non-cluster replica")
		}
		transport, projection := topologyAdmissionConfig(t, source, replicaEndpoint)
		if err := transport.Validate(); err != nil {
			t.Fatal("replica fixture did not supply a structurally valid standalone profile")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		rejected, err := apikeyvalkey.New(ctx, transport, projection)
		if rejected != nil {
			rejected.Close()
			t.Fatal("actual replica was admitted as a standalone projection")
		}
		if !errors.Is(err, apikeyvalkey.ErrUnsupportedTopology) || !errors.Is(err, apikeyvalkey.ErrUnavailable) || err.Error() != "identity.apikey.valkey.unsupported_topology" {
			t.Fatal("actual replica did not fail as an unsupported topology at admission", err)
		}
		if source.calls != 1 || source.observations != 1 || source.remaining != 9 || len(source.attempts) != 1 {
			t.Fatal("rejected topology started source verification, authority observation or another debit")
		}
	})

	next, err := standalone.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if err != nil || next.Validate() != nil || next.Result == nil || next.Quota == nil || next.Quota.Remaining != 8 || next.AttemptID == first.AttemptID || source.calls != 2 || source.observations != 2 || len(source.attempts) != 2 {
		t.Fatal("standalone control did not retain one current source invocation and debit per new attempt")
	}
	if primaryControl.integer(t, "EXISTS", key) != 1 || primaryControl.integer(t, "PEXPIRETIME", key) != next.Result.ValidUntil.UnixMilli() || !time.Now().Before(next.Result.ValidUntil) {
		t.Fatal("source-revocation check lacks a physically warm, unexpired standalone projection")
	}
	source.mu.Lock()
	source.revoked = true
	source.mu.Unlock()
	denied, err := standalone.VerifyAndConsume(t.Context(), projectionAttempt(t, request))
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || source.calls != 3 || source.remaining != 8 {
		t.Fatal("warm standalone projection replaced current source denial with cached authority")
	}
}

// Only the constructor inputs differ from the selected control's fixture;
// the same independent Store/AtomicVerifier remains the sole source owner.
func topologyAdmissionConfig(t *testing.T, source *projectionSource, endpoint string) (apikeyvalkey.Config, apikey.PositiveProjectionConfig) {
	t.Helper()
	var wrapping, namespace [32]byte
	if _, err := rand.Read(wrapping[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(namespace[:]); err != nil {
		t.Fatal(err)
	}
	provider, err := keyring.New(map[string][]byte{"projection-v1": wrapping[:]})
	clear(wrapping[:])
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	namespaceKey, err := apikeyvalkey.NewSecret(namespace[:])
	clear(namespace[:])
	if err != nil {
		t.Fatal(err)
	}
	trust, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("explicit owned Valkey TLS trust required")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit owned Valkey authentication required")
	}
	passwordSecret, err := apikeyvalkey.NewSecret(password)
	clear(password)
	if err != nil {
		t.Fatal(err)
	}
	return apikeyvalkey.Config{
		Profile: "positive-projection", Topology: "standalone", Endpoint: endpoint, Username: "default",
		Password: passwordSecret, NamespaceKey: namespaceKey, TrustPEM: trust,
		MaximumDuration: time.Second, CacheTimeout: 100 * time.Millisecond, MaximumConcurrent: 4, MaximumPayloadBytes: 65536,
	}, apikey.PositiveProjectionConfig{
		Configuration: source.configuration, TenantID: "tenant-a", Store: source, Verifier: source, Authority: source,
		Crypto: crypto, Clock: source, Namespace: "topology-admission", DeploymentEpoch: 1, KeyReference: "projection-v1",
		MaximumDuration: time.Second, MaximumBytes: 65536,
	}
}

// INFO is read over the existing authenticated TLS control, not a synthetic
// protocol peer. Bound replies before allocation and reject ambiguous fields.
func (c *valkeyControl) infoField(t *testing.T, section, field string) string {
	t.Helper()
	c.write(t, "INFO", section)
	line, err := c.reader.ReadSlice('\n')
	if err != nil || len(line) < 4 || len(line) > 32 || line[0] != '$' || line[len(line)-2] != '\r' {
		t.Fatal("owned TLS topology reply failed")
	}
	size, err := strconv.Atoi(string(line[1 : len(line)-2]))
	if err != nil || size < 1 || size > 32768 {
		t.Fatal("owned TLS topology length invalid")
	}
	body := make([]byte, size+2)
	defer clear(body)
	if _, err := io.ReadFull(c.reader, body); err != nil || body[size] != '\r' || body[size+1] != '\n' {
		t.Fatal("owned TLS topology body failed")
	}
	value, found := "", false
	for _, entry := range strings.Split(string(body[:size]), "\r\n") {
		name, candidate, ok := strings.Cut(entry, ":")
		if !ok || name != field {
			continue
		}
		if found {
			t.Fatal("owned TLS topology field ambiguous")
		}
		value, found = candidate, true
	}
	if !found || value == "" {
		t.Fatal("owned TLS topology field missing")
	}
	return value
}
