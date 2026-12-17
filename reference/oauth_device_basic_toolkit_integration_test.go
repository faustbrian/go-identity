//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestReferencePostgresOAuthDeviceBasicToolkitHTTPS(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DEVICE_BASIC_BINARY") == "" {
		t.Skip("no isolated published confidential device consumer supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthDevice: true, oauthDeviceConfidential: true, oauthDeviceBasicToolkit: true})
}

func proveReferenceConfidentialDeviceBasicToolkitHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, clientSecret string, certificate *x509.Certificate) {
	t.Helper()
	toolkit := selectReferenceDeviceBasicToolkit(t, base, origin, certificate)
	if toolkit == nil {
		t.Fatal("explicit confidential consumer fixture requires its isolated binary")
	}
	t.Run("explicit-scope-and-resource", func(t *testing.T) {
		authorization := url.Values{"scope": {"identity:read"}, "resource": {"https://resource.example"}}
		proveReferenceConfidentialDeviceAuthorizationToolkitHTTP(t, ctx, client, base, origin, cookies, csrf, clientSecret, authorization, toolkit)
	})
	t.Run("external-confidential-slow-down", func(t *testing.T) {
		started := time.Now()
		issued := toolkit.run(t, ctx, "issue", clientSecret, "")
		var originalCode string
		var interval int64
		if len(issued) != 6 || json.Unmarshal(issued["device_code"], &originalCode) != nil || len(originalCode) != 43 ||
			json.Unmarshal(issued["interval"], &interval) != nil || interval != 5 {
			t.Fatal("external early poll requires the original advertised device interval")
		}
		window := time.Duration(interval) * time.Second
		if time.Since(started) >= window {
			t.Fatal("external early poll missed the advertised initial polling window")
		}
		out := toolkit.run(t, ctx, "slow_down", clientSecret, originalCode)
		// Start before issuance, not after its response, so the complete poll
		// must finish inside the native grant's initial five-second window.
		if time.Since(started) >= window {
			t.Fatal("external early poll did not complete inside the initial polling window")
		}
		var code string
		if len(out) != 1 || json.Unmarshal(out["error"], &code) != nil || code != "slow_down" {
			t.Fatal("external early poll did not preserve the exact token-free slow_down response")
		}
	})
}

type referenceDeviceBasicToolkit struct {
	binary, origin, referenceOrigin, certificate string
}

func selectReferenceDeviceBasicToolkit(t *testing.T, base, origin string, certificate *x509.Certificate) *referenceDeviceBasicToolkit {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_DEVICE_BASIC_BINARY")
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(base) || !referenceAdminInventoryLoopbackOrigin(origin) || certificate == nil || len(certificate.Raw) == 0 {
		t.Fatal("external confidential device requires its isolated binary and original listener trust")
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	return &referenceDeviceBasicToolkit{binary: binary, origin: base, referenceOrigin: origin, certificate: string(encoded)}
}

// Every phase performs one external published-helper request. Private stdin
// carries only current configured client custody and explicit selection. FD3
// returns the original native JSON without putting secrets in files or stdout.
// There is no native fallback, replacement issuance or uncertain-result retry.
func (s *referenceDeviceBasicToolkit) run(t *testing.T, ctx context.Context, phase, secret, originalCode string) map[string]json.RawMessage {
	t.Helper()
	if s == nil || len(secret) != 43 || phase != "issue" && phase != "pending" && phase != "denied" && phase != "slow_down" && phase != "poll" ||
		phase == "issue" && originalCode != "" || phase != "issue" && len(originalCode) != 43 {
		t.Fatal("invalid selected confidential device phase")
	}
	input := struct {
		Origin, ReferenceOrigin, Certificate, ClientID, ClientSecret, Scope, Resource, DeviceCode, Phase string
	}{s.origin, s.referenceOrigin, s.certificate, referenceConfidentialDeviceClient, secret, "identity:read", "https://resource.example", originalCode, phase}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid bounded private confidential device input")
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal("cannot create private native response pipe")
	}
	defer reader.Close()
	defer writer.Close()
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stopClose := context.AfterFunc(bounded, func() { _ = reader.Close() })
	defer stopClose()
	child := exec.CommandContext(bounded, s.binary, "-test.run=^TestReferenceOAuthDeviceBasicLoopback$", "-test.count=1", "-test.timeout=12s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_OAUTH_DEVICE_BASIC_STDIN=1"}
	child.Stdin = bytes.NewReader(wire)
	child.ExtraFiles = []*os.File{writer}
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	child.Stdout = &output
	if child.Start() != nil {
		t.Fatal("cannot start one-shot external confidential device consumer")
	}
	_ = writer.Close()
	body, readErr := io.ReadAll(io.LimitReader(reader, 16385))
	defer clear(body)
	_ = reader.Close()
	if readErr != nil || len(body) == 0 || len(body) > 16384 {
		cancel()
	}
	childErr := child.Wait()
	if childErr != nil || output.overflow || readErr != nil || len(body) == 0 || len(body) > 16384 {
		t.Fatal("one-shot external confidential consumer failed without fallback")
	}
	marker := []byte("identitytest original confidential device " + phase + " verified")
	if bytes.Count(output.data[:output.length], marker) != 1 || bytes.Contains(body, []byte(secret)) {
		t.Fatal("external confidential consumer lost fixed completion or private custody")
	}
	var out map[string]json.RawMessage
	if json.Unmarshal(body, &out) != nil || out == nil {
		t.Fatal("external confidential consumer did not transfer original native JSON")
	}
	return out
}
