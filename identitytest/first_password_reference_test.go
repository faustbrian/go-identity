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
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceFirstPasswordLoopback borrows the genuine Reference fixture's
// original Email OTP bearer and delivered first-password step-up tuple through
// private stdin. It performs only the selected Set and explicit original-key
// repeat, never Send, signin, recovery, storage access or substitute authority.
// Only the validated secret-free native committed receipt returns to the
// parent, which owns persistence, source-session and password-signin assertions.
func TestReferenceFirstPasswordLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_FIRST_PASSWORD_STDIN") != "1" {
		t.Skip("no isolated Reference first-password fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, Bearer, SendCommandID, Code, NewPassword, RequestKey string
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 32768 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid private first-password fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid first-password loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request := identitytest.FirstPasswordRequest{Client: client, Origin: origin.String(), Bearer: fixture.Bearer,
		SendCommandID: fixture.SendCommandID, Code: fixture.Code, NewPassword: fixture.NewPassword, RequestKey: fixture.RequestKey}
	type receipt struct {
		Set               bool               `json:"set"`
		CommandID         identity.CommandID `json:"commandID"`
		CommitOutcome     string             `json:"commitOutcome"`
		CredentialVersion uint64             `json:"credentialVersion"`
	}
	read := func(response *http.Response, requestErr error) receipt {
		t.Helper()
		if requestErr != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusOK || response.TLS == nil ||
			len(response.TLS.VerifiedChains) == 0 || response.Request == nil || response.Request.URL == nil ||
			response.Request.URL.String() != fixture.Origin+"/v1/password/set" || response.Request.Method != http.MethodPost ||
			response.Request.GetBody != nil || response.Request.Header.Get("Authorization") != "Bearer "+fixture.Bearer ||
			len(response.Request.Header.Values("Authorization")) != 1 || response.Request.Header.Get("Idempotency-Key") != fixture.RequestKey ||
			len(response.Request.Header.Values("Idempotency-Key")) != 1 || len(response.Request.Cookies()) != 0 ||
			response.Request.Header.Get("X-CSRF-Token") != "" || response.Request.Header.Get("Origin") != "" ||
			response.Request.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("first password changed exact native keyed bearer request or verified response custody")
		}
		defer response.Body.Close()
		mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Authorization", "Location"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("native first-password response returned credentials or a redirect")
			}
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1025))
		defer clear(body)
		var result receipt
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err != nil || response.Body.Close() != nil || len(body) > 1024 || mediaErr != nil || mediaType != "application/json" ||
			decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || !result.Set || result.CommitOutcome != "committed" || result.CredentialVersion != 1 {
			t.Fatal("native first password did not return bounded secret-free version-one commitment")
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || string(result.CommandID) == fixture.SendCommandID {
			t.Fatal("native first password did not return its own original canonical command")
		}
		canonical, err := json.Marshal(result)
		defer clear(canonical)
		if err != nil || !bytes.Equal(body, append(canonical, '\n')) {
			t.Fatal("native first-password receipt contains noncanonical or unexpected data")
		}
		for _, value := range []string{fixture.Bearer, fixture.Code, fixture.NewPassword, fixture.RequestKey, fixture.SendCommandID} {
			if value == "" || bytes.Contains(body, []byte(value)) {
				t.Fatal("native first-password receipt disclosed original secret or input custody")
			}
		}
		return result
	}
	response, err := identitytest.IdentitytestFirstPassword(t, ctx, request)
	first := read(response, err)
	response, err = identitytest.IdentitytestFirstPassword(t, ctx, request)
	if repeated := read(response, err); repeated != first {
		t.Fatal("explicit original-key first-password repeat changed native committed metadata")
	}
	canonical, err := json.Marshal(first)
	defer clear(canonical)
	if err != nil {
		t.Fatal("cannot serialize validated secret-free first-password receipt")
	}
	if _, err := fmt.Fprintf(os.Stdout, "identitytest first password committed %s\n", base64.RawStdEncoding.EncodeToString(canonical)); err != nil {
		t.Fatal("cannot return validated native first-password receipt")
	}
}
