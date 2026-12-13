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
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferencePhoneRemovalLoopback sends the disposable Reference fixture's
// original self-removal command without minting authority or reading storage.
// Only the exact validated native pending receipt is returned to the parent.
func TestReferencePhoneRemovalLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PHONE_REMOVAL_STDIN") != "1" {
		t.Skip("no isolated Reference self phone removal fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, CSRF, RequestKey, ProofID, Number, IdentifierID, Reason string
		ExpectedIdentifierVersion, ExpectedVerificationVersion                       uint64
		Cookies                                                                      []struct{ Name, Value string }
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, (16<<10)+1))
	defer clear(wire)
	if err != nil || len(wire) > 16<<10 || json.Unmarshal(wire, &fixture) != nil || len(fixture.Cookies) == 0 || len(fixture.Cookies) > 4 {
		t.Fatal("invalid private self phone removal fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid self phone removal loopback trust")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot isolate original self phone removal browser")
	}
	cookies := make([]*http.Cookie, 0, len(fixture.Cookies))
	private := []string{fixture.CSRF, fixture.RequestKey, fixture.ProofID, fixture.Number, fixture.IdentifierID}
	seen := make(map[string]bool, len(fixture.Cookies))
	for _, value := range fixture.Cookies {
		cookie := &http.Cookie{Name: value.Name, Value: value.Value, Secure: true, HttpOnly: true, Path: "/"}
		if cookie.Valid() != nil || cookie.Value == "" || seen[cookie.Name] {
			t.Fatal("invalid original self phone removal cookie")
		}
		seen[cookie.Name] = true
		cookies = append(cookies, cookie)
		private = append(private, cookie.Value)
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
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestPhoneRemoval(t, ctx, identitytest.PhoneRemovalRequest{
		Client: client, Origin: origin.String(), CSRF: fixture.CSRF, RequestKey: fixture.RequestKey,
		ProofID: fixture.ProofID, Number: fixture.Number, IdentifierID: fixture.IdentifierID, Reason: fixture.Reason,
		ExpectedIdentifierVersion: fixture.ExpectedIdentifierVersion, ExpectedVerificationVersion: fixture.ExpectedVerificationVersion,
	})
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("native self phone removal did not return a response")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
		response.Request == nil || response.Request.URL == nil || response.Request.Method != http.MethodPost ||
		response.Request.URL.String() != origin.String()+"/v1/phone/remove" || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("native self phone removal did not return a verified success")
	}
	for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Authorization", "Location"} {
		if len(response.Header.Values(header)) != 0 {
			t.Fatal("native self phone removal returned unexpected credentials or redirect")
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1025))
	defer clear(body)
	var receipt struct {
		Removed           bool               `json:"removed"`
		CommandID         identity.CommandID `json:"commandID"`
		CommitOutcome     string             `json:"commitOutcome"`
		CascadeID         identity.CascadeID `json:"cascadeID"`
		CascadeGeneration uint64             `json:"cascadeGeneration"`
		CascadeStatus     string             `json:"cascadeStatus"`
	}
	if err != nil || len(body) > 1024 || json.Unmarshal(body, &receipt) != nil || !receipt.Removed ||
		receipt.CommitOutcome != "committed" || receipt.CascadeGeneration == 0 || receipt.CascadeStatus != "pending" {
		t.Fatal("native self phone removal did not admit its pending cascade")
	}
	if _, err := identity.ParseCommandID(string(receipt.CommandID)); err != nil {
		t.Fatal("native self phone removal omitted a valid original command")
	}
	if _, err := identity.ParseCascadeID(string(receipt.CascadeID)); err != nil {
		t.Fatal("native self phone removal omitted a valid pending cascade")
	}
	canonical, err := json.Marshal(receipt)
	defer clear(canonical)
	if err != nil || !bytes.Equal(body, append(canonical, '\n')) {
		t.Fatal("native self phone removal receipt contains unexpected data")
	}
	for _, value := range private {
		if value == "" || bytes.Contains(body, []byte(value)) {
			t.Fatal("native self phone removal receipt carried private fixture data")
		}
	}
	if _, err := fmt.Fprintf(os.Stdout, "identitytest self phone removal pending %s\n", base64.RawStdEncoding.EncodeToString(body)); err != nil {
		t.Fatal("cannot return the validated pending self phone removal receipt")
	}
}
