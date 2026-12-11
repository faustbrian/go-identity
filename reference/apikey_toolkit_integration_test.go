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

// Select the additional exact-key metadata route only for this native fixture.
func referenceAPIKeyToolkitRevocation() bool {
	return os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_BINARY") != "" && os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_REVOCATION") == "1"
}

func referenceAPIKeyToolkitPaging() bool {
	return os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_BINARY") != "" && os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_PAGING") == "1"
}

func referenceAPIKeyToolkitUpdate() bool {
	return os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_BINARY") != "" && os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_UPDATE") == "1"
}

func referenceAPIKeyToolkitRotation() bool {
	return os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_BINARY") != "" && os.Getenv("IDENTITYTEST_REFERENCE_APIKEY_ROTATION") == "1"
}

// Test-only subprocess bridge; Reference does not import identitytest.
func assertExternalAPIKeyCreateConsumer(t *testing.T, ctx context.Context, server *httptest.Server, bearer, user string, terminalKeys ...string) {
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
	revocation := referenceAPIKeyToolkitRevocation()
	update := referenceAPIKeyToolkitUpdate()
	rotation := referenceAPIKeyToolkitRotation()
	if !referenceAPIKeyToolkitPaging() {
		terminalKeys = nil
	}
	wire, err := json.Marshal(struct {
		Origin, Certificate, Bearer string
		Revocation                  bool
		Update                      bool
		Rotation                    bool
		UserID                      string
		TerminalKeys                []string
	}{server.URL, string(certificate), bearer, revocation, update, rotation, user, terminalKeys})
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
	if revocation {
		if !bytes.Contains(output, []byte("identitytest API-key revocation and terminal metadata verified")) {
			t.Fatal("isolated external API-key revocation consumer failed")
		}
		t.Log("external verified HTTPS consumer revoked the issued key and read its terminal metadata")
	}
	if len(terminalKeys) != 0 {
		if !bytes.Contains(output, []byte("identitytest API-key personal metadata paging verified")) {
			t.Fatal("isolated external API-key paging consumer failed")
		}
		t.Log("external verified HTTPS consumer paged its exact active and revoked metadata")
	}
	if update {
		if !bytes.Contains(output, []byte("identitytest API-key update and original retry verified")) {
			t.Fatal("isolated external API-key update consumer failed")
		}
		t.Log("external verified HTTPS consumer narrowed the original key and recovered the exact update")
	}
	if rotation {
		if !bytes.Contains(output, []byte("identitytest API-key rotation and reveal-once retry verified")) {
			t.Fatal("isolated external API-key rotation consumer failed")
		}
		t.Log("external verified HTTPS consumer rotated one successor and recovered without redisclosure")
	}
	t.Log("external verified HTTPS consumer issued the native API key once and recovered its original command without another disclosure")
}
