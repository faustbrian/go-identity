//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Test-only subprocess bridge; Reference does not import identitytest.
func assertExternalAPIKeyCreateConsumer(t *testing.T, ctx context.Context, server *httptest.Server, bearer string) {
	t.Helper()
	const binaryEnv = "IDENTITYTEST_REFERENCE_APIKEY_BINARY"
	binary := os.Getenv(binaryEnv)
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || server == nil || server.Certificate() == nil || bearer == "" {
		t.Fatal("invalid external API-key consumer selection")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	wire, err := json.Marshal(struct{ Origin, Certificate, Bearer string }{server.URL, string(certificate), bearer})
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid isolated API-key fixture envelope")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceAPIKeyCreateLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_APIKEY_STDIN=1")
	command.Stdin = bytes.NewReader(wire)
	output, err := command.Output()
	defer clear(output)
	if err != nil || !bytes.Contains(output, []byte("identitytest API-key issue and reveal-once replay verified")) {
		t.Fatal("isolated external API-key create/replay consumer failed")
	}
	t.Log("external verified HTTPS consumer issued the native API key once and recovered its original command without another disclosure")
}
