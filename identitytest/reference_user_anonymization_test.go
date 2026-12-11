package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceUserAnonymizationLoopback borrows the parent fixture's original
// administrator session, signed device and synchronizer privately through stdin.
// It proves pending admission and original-key replay, not completed erasure.
func TestReferenceUserAnonymizationLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_USER_ANONYMIZATION_STDIN") != "1" {
		t.Skip("no isolated Reference user anonymization fixture supplied")
	}
	var fixture map[string]string
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil || len(fixture) != 10 {
		t.Fatal("invalid isolated user anonymization fixture input")
	}
	for _, field := range []string{"Origin", "Certificate", "CookieName", "CookieValue", "DeviceValue", "UserID", "Reason", "Password", "Synchronizer", "RequestKey"} {
		if fixture[field] == "" {
			t.Fatal("isolated user anonymization fixture omitted an exact required field")
		}
	}
	origin, err := canonicalReferenceDriverOrigin(fixture["Origin"])
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture["Certificate"])) {
		t.Fatal("invalid Reference user anonymization loopback trust")
	}
	if _, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture["CookieName"], SameSite: http.SameSiteStrictMode}); err != nil || fixture["CookieName"] == "__Host-identity_device" {
		t.Fatal("invalid original Reference administrator cookie policy")
	}
	cookies := []*http.Cookie{
		{Name: fixture["CookieName"], Value: fixture["CookieValue"], Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode},
		{Name: "__Host-identity_device", Value: fixture["DeviceValue"], Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode},
	}
	for _, cookie := range cookies {
		if cookie.Valid() != nil {
			t.Fatal("invalid original Reference browser cookie")
		}
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot isolate original Reference browser custody")
	}
	jar.SetCookies(origin, cookies)
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request := identitytest.UserAnonymizationRequest{
		Client: client, Origin: origin.String(), UserID: fixture["UserID"], Reason: fixture["Reason"],
		Password: new(fixture["Password"]), Synchronizer: fixture["Synchronizer"], RequestKey: fixture["RequestKey"],
	}
	initial, err := identitytest.IdentitytestUserAnonymization(t, ctx, request)
	if err != nil || initial == nil {
		t.Fatal("native Reference user anonymization admission did not return a response")
	}
	first := readReferenceUserAnonymizationReceipt(t, initial, fixture)
	defer clear(first)
	request.Password = nil
	replayed, err := identitytest.IdentitytestUserAnonymization(t, ctx, request)
	if err != nil || replayed == nil {
		t.Fatal("native Reference user anonymization replay did not return a response")
	}
	retry := readReferenceUserAnonymizationReceipt(t, replayed, fixture)
	defer clear(retry)
	if !bytes.Equal(first, retry) {
		t.Fatal("native Reference user anonymization replay changed the original pending receipt")
	}
	// Export only the checked original public receipt, never private fixture
	// custody or a reconstructed result. The parent owns later lifecycle proof.
	if _, err := fmt.Fprintf(os.Stdout, "identitytest user anonymization pending %s\n", base64.RawStdEncoding.EncodeToString(first)); err != nil {
		t.Fatal("cannot return the guarded user anonymization pending receipt")
	}
}

func readReferenceUserAnonymizationReceipt(t testing.TB, response *http.Response, fixture map[string]string) []byte {
	t.Helper()
	if response == nil || response.Body == nil {
		t.Fatal("native user anonymization response body is absent")
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("native user anonymization response is not a verified bounded success")
	}
	for _, header := range []string{"Set-Cookie", "Authorization", "X-CSRF-Token"} {
		if len(response.Header.Values(header)) != 0 {
			t.Fatal("native user anonymization response returned unexpected credential custody")
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(body) > 16384 {
		clear(body)
		t.Fatal("native user anonymization response exceeded its complete bounded envelope")
	}
	// Decode strings before export so JSON escaping cannot conceal an echo of
	// original credentials or private target intent in the public receipt.
	decoder := json.NewDecoder(bytes.NewReader(body))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			clear(body)
			t.Fatal("native user anonymization response contains invalid JSON")
		}
		text, isText := token.(string)
		if !isText {
			continue
		}
		for _, field := range []string{"CookieValue", "DeviceValue", "UserID", "Reason", "Password", "Synchronizer", "RequestKey"} {
			if strings.Contains(text, fixture[field]) {
				clear(body)
				t.Fatal("native user anonymization response echoed private fixture custody")
			}
		}
	}
	var receipt struct {
		CommandID              identity.CommandID `json:"commandID"`
		CommitOutcome          string             `json:"commitOutcome"`
		Status                 string             `json:"status"`
		CascadeID              identity.CascadeID `json:"cascadeID"`
		Generation             string             `json:"generation"`
		UserVersion            string             `json:"userVersion"`
		LegalHold              bool               `json:"legalHold"`
		LegalHoldVersion       string             `json:"legalHoldVersion"`
		RetentionPolicyVersion string             `json:"retentionPolicyVersion"`
	}
	decoder = json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF || receipt.CommitOutcome != "committed" || receipt.Status != "pending" {
		clear(body)
		t.Fatal("native user anonymization response did not retain its closed pending contract")
	}
	_, commandErr := identity.ParseCommandID(string(receipt.CommandID))
	_, cascadeErr := identity.ParseCascadeID(string(receipt.CascadeID))
	if commandErr != nil || cascadeErr != nil {
		clear(body)
		t.Fatal("native user anonymization receipt correlation is not canonical")
	}
	for _, version := range []string{receipt.Generation, receipt.UserVersion, receipt.LegalHoldVersion, receipt.RetentionPolicyVersion} {
		value, err := strconv.ParseUint(version, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != version {
			clear(body)
			t.Fatal("native user anonymization receipt version is not a positive canonical decimal")
		}
	}
	return body
}
