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

type referenceEmailRemovalToolkit struct {
	binary      string
	certificate *x509.Certificate
}

func selectReferenceEmailRemovalToolkit(t *testing.T, certificate *x509.Certificate) *referenceEmailRemovalToolkit {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_EMAIL_ADDRESS_REMOVE_BINARY")
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || certificate == nil {
		t.Fatal("external self email removal requires the isolated test binary and TLS fixture")
	}
	return &referenceEmailRemovalToolkit{binary: binary, certificate: certificate}
}

type referenceEmailRemovalToolkitInput struct {
	Origin, Certificate, CSRF, RequestKey, ProofID, AddressID, Reason string
	ExpectedIdentifierVersion, ExpectedVerificationVersion            uint64
	Cookies                                                           []referenceEmailRemovalCookie
}

type referenceEmailRemovalCookie struct{ Name, Value string }

// The child performs the original request. The parent still proves the exact
// same HTTP receipt on replay and independently checks the native effects.
func (s referenceEmailRemovalToolkit) remove(t *testing.T, ctx context.Context, input referenceEmailRemovalToolkitInput, cookies []*http.Cookie) []byte {
	t.Helper()
	input.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.certificate.Raw}))
	for _, cookie := range cookies {
		if cookie == nil || cookie.Valid() != nil || cookie.Value == "" {
			t.Fatal("invalid original self email removal browser cookie")
		}
		input.Cookies = append(input.Cookies, referenceEmailRemovalCookie{cookie.Name, cookie.Value})
	}
	if len(input.Cookies) == 0 || len(input.Cookies) > 4 {
		t.Fatal("invalid original self email removal browser custody")
	}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 16<<10 {
		t.Fatal("invalid isolated self email removal fixture")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, s.binary, "-test.run=^TestReferenceEmailAddressRemoveLoopback$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_EMAIL_ADDRESS_REMOVE_STDIN=1")
	child.Stdin = bytes.NewReader(wire)
	const outputLimit = 32 << 10
	stdout, err := child.StdoutPipe()
	if err != nil || child.Start() != nil {
		t.Fatal("cannot start isolated self email removal consumer")
	}
	output, readErr := io.ReadAll(io.LimitReader(stdout, outputLimit+1))
	defer clear(output)
	if readErr != nil || len(output) > outputLimit {
		cancel()
	}
	if err := child.Wait(); err != nil || readErr != nil || len(output) > outputLimit {
		t.Fatal("isolated self email removal consumer did not complete successfully")
	}
	var receipt []byte
	for line := range bytes.Lines(output) {
		encoded, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest self email removal pending "))
		if !ok {
			continue
		}
		if receipt != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(1024) {
			t.Fatal("invalid self email removal receipt frame")
		}
		receipt, err = base64.RawStdEncoding.Strict().AppendDecode(nil, encoded)
		if err != nil || len(receipt) == 0 {
			t.Fatal("invalid self email removal receipt encoding")
		}
	}
	if len(receipt) == 0 {
		t.Fatal("isolated self email removal consumer omitted its original receipt")
	}
	t.Log("external verified HTTPS consumer returned the original self email removal receipt")
	return receipt
}
