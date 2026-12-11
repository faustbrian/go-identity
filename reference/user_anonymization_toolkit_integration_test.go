//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const referenceUserAnonymizationToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_USER_ANONYMIZATION_BINARY"

type referenceUserAnonymizationToolkit struct {
	binary      string
	certificate *x509.Certificate
}

func selectReferenceUserAnonymizationToolkit(t *testing.T, certificate *x509.Certificate) *referenceUserAnonymizationToolkit {
	t.Helper()
	binary := os.Getenv(referenceUserAnonymizationToolkitBinaryEnv)
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || certificate == nil {
		t.Fatal("external anonymization toolkit requires an absolute test binary and the native TLS fixture")
	}
	return &referenceUserAnonymizationToolkit{binary: binary, certificate: certificate}
}

type referenceUserAnonymizationToolkitInput struct {
	Origin, Certificate, CookieName, CookieValue, DeviceValue string
	UserID, Reason, Password, Synchronizer, RequestKey        string
}

func (s referenceUserAnonymizationToolkit) accept(t *testing.T, ctx context.Context, input referenceUserAnonymizationToolkitInput) []byte {
	t.Helper()
	input.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.certificate.Raw}))
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid isolated anonymization fixture envelope")
	}
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	child := exec.CommandContext(call, s.binary, "-test.run=^TestReferenceUserAnonymizationLoopback$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_USER_ANONYMIZATION_STDIN=1")
	child.Stdin = bytes.NewReader(wire)
	stdout, err := child.StdoutPipe()
	if err != nil || child.Start() != nil {
		t.Fatal("cannot start isolated anonymization consumer")
	}
	output, readErr := io.ReadAll(io.LimitReader(stdout, 32769))
	defer clear(output)
	if readErr != nil || len(output) > 32768 {
		cancel()
	}
	if err := child.Wait(); err != nil || readErr != nil || len(output) > 32768 {
		t.Fatal("isolated anonymization consumer did not complete successfully")
	}
	var receipt []byte
	for line := range bytes.Lines(output) {
		encoded, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest user anonymization pending "))
		if !ok {
			continue
		}
		if receipt != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(16384) {
			t.Fatal("invalid isolated anonymization receipt frame")
		}
		receipt, err = base64.RawStdEncoding.Strict().AppendDecode(nil, encoded)
		if err != nil || len(receipt) == 0 {
			t.Fatal("invalid isolated anonymization receipt encoding")
		}
	}
	if len(receipt) == 0 {
		t.Fatal("isolated anonymization consumer did not return the original receipt")
	}
	for _, value := range []string{input.Password, input.CookieValue, input.DeviceValue, input.Synchronizer, input.RequestKey} {
		if value == "" || bytes.Contains(receipt, []byte(value)) {
			t.Fatal("invalid isolated anonymization receipt custody")
		}
	}
	t.Log("external verified HTTPS consumer recovered the original pending receipt")
	return receipt
}
