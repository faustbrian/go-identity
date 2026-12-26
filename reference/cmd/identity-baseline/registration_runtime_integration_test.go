//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestBaselineOAuthRegistrationNormalExecutable(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	binary := os.Getenv("IDENTITY_BASELINE_BINARY")
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		t.Fatal("explicit normally built baseline executable required")
	}
	dsn, _ := baselineTestDatabase(t, ctx)
	root := t.TempDir()
	directory := filepath.Join(root, "baseline")
	invoke := func(args ...string) {
		t.Helper()
		command := exec.CommandContext(ctx, binary, args...)
		command.WaitDelay = 2 * time.Second
		var output bytes.Buffer
		command.Stdout, command.Stderr = &output, &output
		if err := command.Start(); err != nil {
			t.Fatal("normal executable did not start")
		}
		t.Logf("operator command PID %d", command.Process.Pid)
		if err := command.Wait(); err != nil {
			t.Fatal("normal executable operation failed")
		}
	}
	invoke("init", "--local-capture", "--directory", directory)
	secrets, err := loadCredentials(directory, time.Now())
	if err != nil {
		t.Fatal("original baseline credentials unavailable")
	}
	dsnPath, inputPath := filepath.Join(root, "postgres.dsn"), filepath.Join(root, "oauth.json")
	if err := os.WriteFile(dsnPath, []byte(dsn), 0600); err != nil {
		t.Fatal(err)
	}
	input := registrationInputFixture(t)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal("original input encoding failed")
	}
	if err := os.WriteFile(inputPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("loopback reservation failed")
	}
	address := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	origin := "https://" + address
	args := []string{"--local-capture", "--directory", directory, "--dsn-file", dsnPath, "--origin", origin, "--oauth-registration-file", inputPath}
	invoke(append([]string{"migrate"}, args...)...)
	denied := exec.CommandContext(ctx, binary, append([]string{"serve"}, args...)...)
	denied.WaitDelay = 2 * time.Second
	if err := denied.Start(); err != nil {
		t.Fatal("unprovisioned command did not start")
	}
	t.Logf("unprovisioned serving PID %d", denied.Process.Pid)
	if err := denied.Wait(); err == nil {
		t.Fatal("serve silently provisioned missing native initial-token custody")
	}
	// This separate operator invocation is the only token-provisioning step.
	invoke(append([]string{"provision-oauth-registration"}, args...)...)
	invoke(append([]string{"provision-oauth-registration"}, args...)...)
	serving, stop := context.WithCancel(ctx)
	defer stop()
	command := exec.CommandContext(serving, binary, append([]string{"serve"}, args...)...)
	command.WaitDelay = 2 * time.Second
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal("serving output unavailable")
	}
	if err := command.Start(); err != nil {
		t.Fatal("normal server did not start")
	}
	t.Logf("normal serving PID %d", command.Process.Pid)
	defer func() {
		_ = command.Process.Signal(os.Interrupt)
		if err := command.Wait(); err != nil && ctx.Err() == nil {
			t.Error("normal server did not shut down cleanly")
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "local HTTPS baseline ready; captured mail stays in the private directory\n" {
		t.Fatal("provisioned normal executable did not become ready")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(secrets.Certificate)) {
		t.Fatal("local certificate trust unavailable")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trust}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	assertBaselineJWKS(t, ctx, client, origin, input.SigningKeyID)
	metadata, err := json.Marshal(map[string]any{
		"public": true, "client_name": "Local executable registration",
		"redirect_uris": input.Redirects, "token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"scope": input.AllowedScopes[0],
	})
	if err != nil {
		t.Fatal("public registration input unavailable")
	}
	for index, want := range []int{http.StatusCreated, http.StatusUnauthorized} {
		attempt := index + 1
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/register", bytes.NewReader(metadata))
		if err != nil {
			t.Fatal("local registration request unavailable")
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+input.InitialAccessToken)
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("registration attempt %d: HTTPS request failed", attempt)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil {
			t.Fatalf("registration attempt %d status=%d: response read failed", attempt, response.StatusCode)
		}
		if closeErr != nil {
			t.Fatalf("registration attempt %d status=%d: response close failed", attempt, response.StatusCode)
		}
		if len(body) > 16384 {
			t.Fatalf("registration attempt %d status=%d: response exceeds 16384-byte maximum", attempt, response.StatusCode)
		}
		if response.StatusCode != want {
			t.Fatalf("registration attempt %d: status=%d; want=%d", attempt, response.StatusCode, want)
		}
		var result map[string]json.RawMessage
		if json.Unmarshal(body, &result) != nil {
			t.Fatalf("registration attempt %d status=%d: response is not a JSON object", attempt, response.StatusCode)
		}
		if index == 0 {
			encodedID, present := result["client_id"]
			if !present {
				t.Fatalf("registration attempt %d status=%d: missing client_id field", attempt, response.StatusCode)
			}
			var id string
			if json.Unmarshal(encodedID, &id) != nil {
				t.Fatalf("registration attempt %d status=%d: client_id is not a string", attempt, response.StatusCode)
			}
			if id == "" {
				t.Fatalf("registration attempt %d status=%d: client_id is empty", attempt, response.StatusCode)
			}
			for _, secret := range []string{"client_secret", "registration_access_token", "registration_client_uri"} {
				if _, present := result[secret]; present {
					t.Fatalf("registration attempt %d status=%d: unexpected %s field", attempt, response.StatusCode, secret)
				}
			}
		}
	}
}

// assertBaselineJWKS proves the default JWT access issuer advertises the
// canonical jwks_uri and serves the original key provisioning activated.
func assertBaselineJWKS(t *testing.T, ctx context.Context, client *http.Client, origin, kid string) {
	t.Helper()
	get := func(path string, into any) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal(path, "request unavailable")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(path, "HTTPS request failed")
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d; want=200", path, response.StatusCode)
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(into); err != nil {
			t.Fatal(path, "response is not JSON")
		}
	}
	var discovery struct {
		JWKSURI string `json:"jwks_uri"`
	}
	get("/.well-known/openid-configuration", &discovery)
	if discovery.JWKSURI != origin+"/.well-known/jwks.json" {
		t.Fatalf("discovery jwks_uri=%q; want the canonical JWKS route", discovery.JWKSURI)
	}
	var set struct {
		Keys []struct {
			KID string `json:"kid"`
		} `json:"keys"`
	}
	get("/.well-known/jwks.json", &set)
	for _, key := range set.Keys {
		if key.KID == kid {
			return
		}
	}
	t.Fatalf("JWKS serves %d keys without the original kid", len(set.Keys))
}
