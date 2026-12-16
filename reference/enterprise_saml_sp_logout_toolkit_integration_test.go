//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const referenceSAMLSPLogoutToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_SAML_SP_LOGOUT_START_BINARY"

func referenceSAMLSPLogoutToolkitSelected(redirectEndpoint string) bool {
	return redirectEndpoint != "" && os.Getenv(referenceSAMLSPLogoutToolkitBinaryEnv) != ""
}

// startReferenceSAMLSPLogoutToolkit originates the selected first START in the
// published child. It must only be called in the explicitly selected branch;
// an uncertain/failing result is fatal, never a fallback to another native POST.
// Only original HTTP response data is restored for the incumbent assertions;
// neither TLS evidence nor a Request is synthesized on the transferred response.
func startReferenceSAMLSPLogoutToolkit(t *testing.T, ctx context.Context, base *http.Client,
	origin, providerPath, finalRedirect, csrf, key, sessionID string, originalCookies []*http.Cookie,
) *http.Response {
	t.Helper()
	binary := os.Getenv(referenceSAMLSPLogoutToolkitBinaryEnv)
	provider, selected := strings.CutPrefix(providerPath, "/saml2/")
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(origin) || base == nil || !selected || provider == "" ||
		len(originalCookies) != 2 || csrf == "" || key == "" || sessionID == "" {
		t.Fatal("external SP logout requires the genuine original browser and installed provider")
	}
	client := *base
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external SP logout")
	}
	for _, cookie := range originalCookies {
		if cookie == nil || cookie.Value == "" || len(cookie.Value) > 8192 {
			t.Fatal("invalid original SP logout browser pair")
		}
		request.AddCookie(cookie)
	}
	response, err := client.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original SP logout browser observation failed")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
	defer clear(body)
	var observed struct {
		Authenticated bool
		Principal     *struct{ TenantID, UserID string }
		Session       *struct{ ID string }
	}
	if readErr != nil || len(body) > 32768 || json.Unmarshal(body, &observed) != nil || response.StatusCode != http.StatusOK ||
		!observed.Authenticated || observed.Session == nil || observed.Session.ID != sessionID || observed.Principal == nil ||
		observed.Principal.TenantID == "" || observed.Principal.UserID == "" || response.TLS == nil || !response.TLS.HandshakeComplete ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 || len(response.Header.Values("Set-Cookie")) != 0 ||
		len(response.Header.Values("Location")) != 0 {
		t.Fatal("external SP logout did not authenticate the exact original native session")
	}
	_ = response.Body.Close()
	certificate := response.TLS.PeerCertificates[0]
	if certificate == nil || certificate.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("external SP logout requires verified listener trust")
	}
	input := struct {
		Origin, Certificate, ProviderID, FinalRedirect, CSRF, RequestKey string
		TenantID, UserID, SessionID                                      string
		Cookies                                                          []struct{ Name, Value string }
	}{
		Origin: origin, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})),
		ProviderID: provider, FinalRedirect: finalRedirect, CSRF: csrf, RequestKey: key,
		TenantID: observed.Principal.TenantID, UserID: observed.Principal.UserID, SessionID: sessionID,
	}
	for _, cookie := range originalCookies {
		input.Cookies = append(input.Cookies, struct{ Name, Value string }{cookie.Name, cookie.Value})
	}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 {
		t.Fatal("original SP logout browser exceeds private transfer bound")
	}
	resultReader, resultWriter, err := os.Pipe()
	if err != nil {
		t.Fatal("cannot open private SP logout response pipe")
	}
	defer resultReader.Close()
	defer resultWriter.Close()
	bounded, cancel := context.WithTimeout(ctx, 19*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceSAMLSPLogoutStartLoopback$", "-test.count=1", "-test.timeout=18s", "-test.v")
	command.Env = []string{"IDENTITYTEST_REFERENCE_SAML_SP_LOGOUT_START_STDIN=1", "GOMAXPROCS=2"}
	command.Stdin = bytes.NewReader(wire)
	command.ExtraFiles = []*os.File{resultWriter}
	command.WaitDelay = time.Second
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	command.Stdout, command.Stderr = &output, io.Discard
	if err := command.Start(); err != nil {
		t.Fatal("cannot start isolated published SP logout consumer")
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = command.Wait()
		}
	}()
	// Close the parent's writer immediately: only the child owns the private
	// response stream, and its normal exit/cancellation must make reads finish.
	_ = resultWriter.Close()
	const resultLimit = 131072
	result, readErr := io.ReadAll(io.LimitReader(resultReader, resultLimit+1))
	defer clear(result)
	waitErr := command.Wait()
	waited = true
	marker := []byte("identitytest first original-browser SP logout START verified")
	if readErr != nil || len(result) > resultLimit || waitErr != nil || bounded.Err() != nil || output.overflow ||
		!bytes.Contains(output.data[:output.length], marker) {
		if _, location, found := bytes.Cut(output.data[:output.length], []byte("reference_saml_sp_logout_test.go:")); found {
			if digits, _, found := bytes.Cut(location, []byte(":")); found && len(digits) <= 4 {
				if line, err := strconv.Atoi(string(digits)); err == nil && line > 0 {
					t.Fatalf("isolated SP logout consumer failed (child assertion line %d)", line)
				}
			}
		}
		t.Fatal("isolated SP logout consumer did not transfer its first native response")
	}
	var native struct {
		StatusCode int
		Header     http.Header
		Body       []byte
	}
	decoder := json.NewDecoder(bytes.NewReader(result))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&native) != nil || decoder.Decode(new(any)) != io.EOF || native.StatusCode != http.StatusSeeOther || native.Header == nil || len(native.Body) > 32768 {
		clear(native.Body)
		t.Fatal("invalid private original SP logout response transfer")
	}
	t.Cleanup(func() { clear(native.Body) })
	t.Log("external verified HTTPS consumer passed: identitytest first original-browser SP logout START verified")
	return &http.Response{StatusCode: native.StatusCode, Header: native.Header, Body: io.NopCloser(bytes.NewReader(native.Body))}
}
