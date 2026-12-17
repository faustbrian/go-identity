//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type referenceDeviceToolkit struct {
	binary, origin, referenceOrigin, certificate string
}

type referenceDeviceToolkitInput struct {
	Origin, ReferenceOrigin, Certificate, ClientID, Scope, Resource, DeviceCode, Phase, OutputPath string
}

func selectReferenceDeviceToolkit(t *testing.T, base, origin string, certificate *x509.Certificate) *referenceDeviceToolkit {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DEVICE_BINARY")
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(base) || !referenceAdminInventoryLoopbackOrigin(origin) || certificate == nil || len(certificate.Raw) == 0 {
		t.Fatal("external public device consumer requires its isolated binary and original loopback listener certificate")
	}
	// The native fixture owns this httptest listener. Borrow its exact trust
	// anchor without depending on an optional discovery route or browser state.
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	return &referenceDeviceToolkit{binary: binary, origin: base, referenceOrigin: origin, certificate: string(encoded)}
}

// Every selected phase invokes the isolated published consumer exactly once.
// Its result is the original native response, not a credential reconstructed
// from a marker or a second call. Any failure ends this fixture without native
// fallback, replacement issuance or recovery of an uncertain token result.
func (s *referenceDeviceToolkit) run(t *testing.T, ctx context.Context, phase, originalCode string) map[string]json.RawMessage {
	t.Helper()
	if s == nil || phase != "issue" && phase != "poll" && phase != "expired" || phase == "issue" && originalCode != "" || phase != "issue" && originalCode == "" {
		t.Fatal("invalid selected original device consumer phase")
	}
	outputPath := filepath.Join(t.TempDir(), "native-device-response.json")
	input := referenceDeviceToolkitInput{
		Origin: s.origin, ReferenceOrigin: s.referenceOrigin, Certificate: s.certificate,
		ClientID: referenceDeviceClient, Scope: "identity:read", Resource: "https://resource.example",
		DeviceCode: originalCode, Phase: phase, OutputPath: outputPath,
	}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid bounded private original device consumer input")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, s.binary, "-test.run=^TestReferenceOAuthDeviceLoopback$", "-test.count=1", "-test.timeout=12s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_OAUTH_DEVICE_STDIN=1"}
	child.Stdin = bytes.NewReader(wire)
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	child.Stdout = &output
	if err := child.Run(); err != nil || output.overflow {
		t.Fatal("one-shot external public device consumer failed without fallback")
	}
	marker := []byte("identitytest original public device " + phase + " verified")
	if bytes.Count(output.data[:output.length], marker) != 1 {
		t.Fatal("one-shot external public device consumer omitted its fixed completion marker")
	}
	result, err := os.Open(outputPath)
	if err != nil {
		t.Fatal("external public device consumer omitted its private original native response")
	}
	defer result.Close()
	info, err := result.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() < 1 || info.Size() > 16384 {
		t.Fatal("external public device response exceeded private regular-file custody")
	}
	body, err := io.ReadAll(io.LimitReader(result, 16385))
	defer clear(body)
	if err != nil || len(body) == 0 || len(body) > 16384 {
		t.Fatal("external public device response exceeded bounded transfer custody")
	}
	var out map[string]json.RawMessage
	if json.Unmarshal(body, &out) != nil || out == nil {
		t.Fatal("external public device consumer did not transfer original native JSON")
	}
	return out
}
