//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// The already selected native parent provisions the original initial token
// before this seam. Selecting the child replaces only the first public POST;
// the parent retains its independent durable and consumed-token assertions.
func runExternalOAuthDynamicRegistration(t *testing.T, ctx context.Context, origin string, certificate []byte, originalToken string) map[string]json.RawMessage {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DYNAMIC_REGISTRATION_BINARY")
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(origin) || len(certificate) == 0 || len(originalToken) == 0 {
		t.Fatal("external registration requires original local HTTPS trust and provisioned authorization")
	}
	outputPath := filepath.Join(t.TempDir(), "native-public-registration.json")
	input := struct {
		Origin, ReferenceOrigin, Certificate, InitialAccessToken, RedirectURI, OutputPath string
	}{
		Origin: origin, ReferenceOrigin: origin,
		Certificate:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
		InitialAccessToken: originalToken, RedirectURI: referenceOIDCRedirect, OutputPath: outputPath,
	}
	// Reuse the established bounded private-stdin binary runner. It requires
	// process success and the child's fixed marker, redacts subprocess failures,
	// bounds captured stdout and owns cancellation/pipe shutdown; no new runner
	// or Reference-to-toolkit import is needed.
	runExternalAdminConsumer(t, ctx, binary, input,
		"TestReferenceOAuthDynamicRegistrationLoopback", "IDENTITYTEST_REFERENCE_OAUTH_DYNAMIC_REGISTRATION_STDIN",
		"identitytest original public dynamic registration verified", "reference_oauth_dynamic_registration_test.go:")
	result, err := os.Open(outputPath)
	if err != nil {
		t.Fatal("external registration omitted original public result")
	}
	defer result.Close()
	info, err := result.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() < 1 || info.Size() > 16384 {
		t.Fatal("external registration lost private regular-file result custody")
	}
	body, err := io.ReadAll(io.LimitReader(result, 16385))
	defer clear(body)
	if err != nil || len(body) == 0 || len(body) > 16384 || bytes.Contains(body, []byte(originalToken)) {
		t.Fatal("external registration returned unbounded or credential-bearing result")
	}
	var out map[string]json.RawMessage
	if json.Unmarshal(body, &out) != nil || out == nil {
		t.Fatal("external registration did not return original native JSON")
	}
	return out
}
