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
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOAuthFirstPasswordLoopback borrows the genuine Reference
// fixture's original browser, current synchronizer and already-issued proof
// through private stdin. It performs only Set and its explicit original-key
// repeat, never signin, reauthentication, storage access or substitute authority.
// Only validated secret-free native metadata returns to the parent, which owns
// durable one-write, proof-consumption and source/sibling-session assertions.
func TestReferenceOAuthFirstPasswordLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_FIRST_PASSWORD_STDIN") != "1" {
		t.Skip("no isolated Reference OAuth first-password fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, CSRF, ProofID, NewPassword, RequestKey string
		Cookie                                                      *http.Cookie
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 32768 || decoder.Decode(&fixture) != nil || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid private OAuth first-password fixture input")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) || fixture.Cookie == nil || fixture.Cookie.Valid() != nil ||
		fixture.Cookie.Name != "__Host-session" || fixture.Cookie.Value == "" || fixture.Cookie.Path != "/" || fixture.Cookie.Domain != "" ||
		!fixture.Cookie.Secure || !fixture.Cookie.HttpOnly || fixture.Cookie.Partitioned || fixture.Cookie.MaxAge < 0 {
		t.Fatal("invalid original OAuth first-password browser custody or loopback trust")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot adopt original OAuth first-password browser custody")
	}
	jar.SetCookies(origin, []*http.Cookie{fixture.Cookie})
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request := identitytest.OAuthFirstPasswordRequest{Client: client, Origin: origin.String(), CSRF: fixture.CSRF,
		ProofID: fixture.ProofID, NewPassword: fixture.NewPassword, RequestKey: fixture.RequestKey}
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
			response.Request.URL.String() != fixture.Origin+"/v1/password/set" || response.Request.Method != http.MethodPost || response.ProtoMajor != 1 ||
			response.Request.GetBody != nil || len(response.Request.Header.Values("Authorization")) != 0 || response.Request.Header.Get("X-API-Key") != "" ||
			response.Request.Header.Get("Idempotency-Key") != fixture.RequestKey || len(response.Request.Header.Values("Idempotency-Key")) != 1 ||
			response.Request.Header.Get("X-CSRF-Token") != fixture.CSRF || len(response.Request.Header.Values("X-CSRF-Token")) != 1 ||
			response.Request.Header.Get("Origin") != fixture.Origin || response.Request.Header.Get("Content-Type") != "application/json" ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("OAuth first password changed the exact native keyed browser request or verified response custody")
		}
		defer response.Body.Close()
		cookies, retained := response.Request.Cookies(), jar.Cookies(origin)
		if len(cookies) != 1 || cookies[0].Name != fixture.Cookie.Name || cookies[0].Value != fixture.Cookie.Value ||
			len(retained) != 1 || retained[0].Name != fixture.Cookie.Name || retained[0].Value != fixture.Cookie.Value {
			t.Fatal("OAuth first password replaced original browser custody")
		}
		mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "X-MFA-Token", "Authorization", "Location"} {
			if len(response.Header.Values(header)) != 0 {
				t.Fatal("native OAuth first-password response returned credentials or a redirect")
			}
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1025))
		defer clear(body)
		var result receipt
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err != nil || response.Body.Close() != nil || len(body) > 1024 || mediaErr != nil || mediaType != "application/json" ||
			decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || !result.Set || result.CommitOutcome != "committed" || result.CredentialVersion != 1 {
			t.Fatal("native OAuth first password did not return bounded secret-free version-one commitment")
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || string(result.CommandID) == fixture.ProofID {
			t.Fatal("native OAuth first password did not return its own original canonical command")
		}
		canonical, err := json.Marshal(result)
		defer clear(canonical)
		if err != nil || !bytes.Equal(body, append(canonical, '\n')) {
			t.Fatal("native OAuth first-password receipt contains noncanonical or unexpected data")
		}
		for _, value := range []string{fixture.Cookie.Value, fixture.CSRF, fixture.ProofID, fixture.NewPassword, fixture.RequestKey} {
			if value == "" || bytes.Contains(body, []byte(value)) {
				t.Fatal("native OAuth first-password receipt disclosed original secret or input custody")
			}
		}
		return result
	}
	response, err := identitytest.IdentitytestOAuthFirstPassword(t, ctx, request)
	first := read(response, err)
	response, err = identitytest.IdentitytestOAuthFirstPassword(t, ctx, request)
	if repeated := read(response, err); repeated != first {
		t.Fatal("explicit original-key OAuth first-password repeat changed native committed metadata")
	}
	canonical, err := json.Marshal(first)
	defer clear(canonical)
	if err != nil {
		t.Fatal("cannot serialize validated secret-free OAuth first-password receipt")
	}
	if _, err := fmt.Fprintf(os.Stdout, "identitytest oauth first password committed %s\n", base64.RawStdEncoding.EncodeToString(canonical)); err != nil {
		t.Fatal("cannot return validated native OAuth first-password receipt")
	}
}
