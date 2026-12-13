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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type referencePhoneRemovalToolkit struct {
	binary      string
	certificate *x509.Certificate
}

func selectReferencePhoneRemovalToolkit(t *testing.T, mode string, certificate *x509.Certificate) *referencePhoneRemovalToolkit {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_PHONE_REMOVAL_BINARY")
	if mode != "http" || binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || certificate == nil {
		t.Fatal("external self phone removal requires the isolated test binary and TLS fixture")
	}
	return &referencePhoneRemovalToolkit{binary: binary, certificate: certificate}
}

type referencePhoneRemovalToolkitInput struct {
	Origin, Certificate, CSRF, RequestKey, ProofID, Number, IdentifierID, Reason string
	ExpectedIdentifierVersion, ExpectedVerificationVersion                       uint64
	Cookies                                                                      []struct{ Name, Value string }
}

func (s referencePhoneRemovalToolkit) remove(t *testing.T, ctx context.Context, input referencePhoneRemovalToolkitInput, cookies []*http.Cookie) []byte {
	t.Helper()
	if !referenceAdminInventoryLoopbackOrigin(input.Origin) || len(cookies) == 0 || len(cookies) > 4 {
		t.Fatal("invalid original self phone removal browser custody")
	}
	input.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.certificate.Raw}))
	for _, cookie := range cookies {
		if cookie == nil || cookie.Valid() != nil || cookie.Value == "" {
			t.Fatal("invalid original self phone removal cookie")
		}
		input.Cookies = append(input.Cookies, struct{ Name, Value string }{cookie.Name, cookie.Value})
	}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 16<<10 {
		t.Fatal("invalid isolated self phone removal fixture")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, s.binary, "-test.run=^TestReferencePhoneRemovalLoopback$", "-test.count=1", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_PHONE_REMOVAL_STDIN=1"}
	child.Stdin = bytes.NewReader(wire)
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	const outputLimit = 32 << 10
	stdout, err := child.StdoutPipe()
	if err != nil || child.Start() != nil {
		t.Fatal("cannot start isolated self phone removal consumer")
	}
	output, readErr := io.ReadAll(io.LimitReader(stdout, outputLimit+1))
	defer clear(output)
	if readErr != nil || len(output) > outputLimit {
		cancel()
	}
	if err := child.Wait(); err != nil || readErr != nil || len(output) > outputLimit {
		t.Fatal("isolated self phone removal consumer did not complete successfully")
	}
	var receipt []byte
	for line := range bytes.Lines(output) {
		encoded, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest self phone removal pending "))
		if !ok {
			continue
		}
		if receipt != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(1024) {
			t.Fatal("invalid self phone removal receipt frame")
		}
		receipt, err = base64.RawStdEncoding.Strict().DecodeString(string(encoded))
		if err != nil || len(receipt) == 0 {
			t.Fatal("invalid self phone removal receipt encoding")
		}
	}
	if len(receipt) == 0 {
		t.Fatal("isolated self phone removal consumer omitted its original receipt")
	}
	t.Log("external verified HTTPS consumer returned the original self phone removal receipt")
	return receipt
}
