//go:build integration

package sessionvalkey

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"time"

	valkey "github.com/valkey-io/valkey-go"
)

// restoreFixtureBaseline returns the shared TLS Valkey fixture to its
// baseline before any test runs: the default user may run INFO again, and
// the server is a primary. TestNativeTLSValkey revokes INFO and
// TestAPreWriteRefusalIsADefiniteFailure demotes the server, each restoring
// it only in a defer or cleanup, which a test process killed mid-test, as a
// mutation run's timeout kills it, never runs; every later run would then
// fail against the changed fixture. A fixture at baseline is unchanged.
func restoreFixtureBaseline() {
	address := os.Getenv("VALKEY_TLS_ADDRESS")
	if address == "" {
		return
	}
	ca, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		panic("fixture CA unavailable")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		panic("fixture password unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		panic("invalid fixture CA")
	}
	client, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{address}, Username: "default", Password: string(password), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots}, ForceSingleClient: true, DisableCache: true, DisableRetry: true})
	if err != nil {
		panic("fixture control unavailable")
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Do(ctx, client.B().AclSetuser().Username("default").Rule("+info").Build()).Error(); err != nil {
		panic("fixture INFO permission could not be restored")
	}
	if err := client.Do(ctx, client.B().Replicaof().No().One().Build()).Error(); err != nil {
		panic("fixture could not be made a primary")
	}
}
