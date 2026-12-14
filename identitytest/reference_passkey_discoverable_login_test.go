package identitytest_test

import (
	"bufio"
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
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePasskeyDiscoverableLoginLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_DISCOVERABLE_LOGIN_STDIN") != "1" {
		t.Skip("no isolated Reference usernameless passkey login fixture supplied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	const maximumAssertion = 262144
	reader := bufio.NewReaderSize(os.Stdin, maximumAssertion+17)
	readFrame := func(maximum int) []byte {
		t.Helper()
		wire, err := reader.ReadSlice('\n')
		if err != nil || len(wire) < 2 || len(wire) > maximum+1 {
			t.Fatal("invalid bounded usernameless passkey login input frame")
		}
		return wire[:len(wire)-1]
	}
	first := readFrame(32768)
	var input struct {
		Endpoint, CeremonyOrigin, Certificate string
		TenantID, UserID, CookieName          string
	}
	decoder := json.NewDecoder(bytes.NewReader(first))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.CeremonyOrigin != "https://identity.example" || input.TenantID == "" || input.UserID == "" || input.CookieName != "__Host-session" {
		clear(first)
		t.Fatal("invalid isolated usernameless passkey fixture envelope")
	}
	clear(first)
	endpoint, err := canonicalReferenceDriverOrigin(input.Endpoint)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(input.Certificate)) {
		t.Fatal("invalid usernameless passkey fixture loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated usernameless passkey browser jar")
	}
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("cannot create caller-owned usernameless passkey completion command")
	}
	var assertion json.RawMessage
	defer func() { clear(assertion) }()
	response, err := identitytest.IdentitytestPasskeyDiscoverableLogin(t, ctx, identitytest.PasskeyDiscoverableLoginRequest{
		Client: client, Origin: endpoint.String(), ReferenceOrigin: input.CeremonyOrigin,
		OptionsKey: "external-passkey-discoverable-login-options", CommandID: string(command),
		Assert: func(ctx context.Context, options identitytest.PasskeyLoginOptions) (json.RawMessage, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if options.ReferenceOrigin != input.CeremonyOrigin || options.RelyingPartyID != "identity.example" || len(options.Options) == 0 || len(options.Options) > maximumAssertion || len(options.Challenge) == 0 || len(options.Challenge) > 1024 {
				t.Fatal("usernameless login did not receive bounded original native options for configured RP")
			}
			var original struct {
				PublicKey struct {
					Challenge        string            `json:"challenge"`
					RPID             string            `json:"rpId"`
					UserVerification string            `json:"userVerification"`
					AllowCredentials []json.RawMessage `json:"allowCredentials"`
				} `json:"publicKey"`
			}
			if json.Unmarshal(options.Options, &original) != nil || original.PublicKey.Challenge != options.Challenge || original.PublicKey.RPID != options.RelyingPartyID || original.PublicKey.UserVerification != "required" || len(original.PublicKey.AllowCredentials) != 0 {
				t.Fatal("usernameless login changed native challenge/UV or selected identified credentials")
			}
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(options.Challenge)
			canonical := err == nil && len(decoded) > 0 && base64.RawURLEncoding.EncodeToString(decoded) == options.Challenge
			clear(decoded)
			if !canonical {
				t.Fatal("usernameless login challenge is not a canonical control token")
			}
			if _, err := fmt.Fprintf(os.Stdout, "identitytest-passkey-assertion %s\n", options.Challenge); err != nil {
				t.Fatal("usernameless passkey challenge control delivery failed")
			}
			second := readFrame(maximumAssertion + 16)
			defer clear(second)
			var supplied struct{ Assertion json.RawMessage }
			decoder := json.NewDecoder(bytes.NewReader(second))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&supplied) != nil || decoder.Decode(new(any)) != io.EOF || len(supplied.Assertion) == 0 || len(supplied.Assertion) > maximumAssertion {
				t.Fatal("invalid original native discoverable assertion frame")
			}
			assertion = supplied.Assertion
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("usernameless passkey login requires exactly two input frames and closed stdin")
			}
			return assertion, nil
		},
	})
	if err != nil || response == nil {
		t.Fatal("genuine Reference usernameless passkey login did not return a response")
	}
	defer response.Body.Close()
	request := response.Request
	if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || request == nil || request.URL == nil || request.Method != http.MethodPost || request.URL.String() != endpoint.String()+"/v1/passkey/signin-verify" || request.Host != "identity.example" || request.Header.Get("Origin") != input.CeremonyOrigin || request.Header.Get("Authorization") != "" || request.GetBody != nil || len(response.Header.Values("Set-Cookie")) != 1 || len(response.Header.Values("X-CSRF-Token")) != 1 {
		t.Fatal("genuine usernameless login lost original unread HTTPS response custody")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(response, &signed) != nil || !signed.SignedIn || signed.ChallengeRequired || signed.CommitOutcome != "committed" || signed.CommandID != command || signed.SessionID == "" || signed.Error != "" {
		t.Fatal("genuine usernameless passkey login did not commit its original ordinary session")
	}
	if _, err := session.ParseCSRFToken(response.Header.Get("X-CSRF-Token")); err != nil {
		t.Fatal("native usernameless passkey login omitted genuine synchronizer")
	}
	cookies := response.Cookies()
	if len(cookies) != 1 || cookies[0].Name != input.CookieName || cookies[0].Value == "" || cookies[0].Domain != "" || cookies[0].Path != "/" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].MaxAge != 0 || !cookies[0].Expires.IsZero() {
		t.Fatal("native usernameless passkey login changed ordinary browser cookie policy")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: input.CookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid native usernameless passkey session policy")
	}
	adopted, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal("cannot adopt original genuine usernameless passkey session response")
	}
	currentResponse, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{Client: client, Origin: endpoint.String(), ReferenceOrigin: input.CeremonyOrigin, Session: &adopted})
	if err != nil || currentResponse == nil {
		t.Fatal("native usernameless passkey session read did not return a response")
	}
	var current referenceSessionProjection
	if readReferenceConsumerJSON(currentResponse, &current) != nil || currentResponse.StatusCode != http.StatusOK || currentResponse.TLS == nil || len(currentResponse.TLS.VerifiedChains) == 0 || currentResponse.Request.URL.String() != endpoint.String()+"/v1/session/get" || currentResponse.Request.Host != "identity.example" || currentResponse.Request.Header.Get("Origin") != input.CeremonyOrigin || len(currentResponse.Header.Values("Set-Cookie")) != 0 || !current.Authenticated || current.Principal == nil || current.Session == nil || string(current.Principal.TenantID) != input.TenantID || string(current.Principal.UserID) != input.UserID || current.Session.ID != signed.SessionID {
		t.Fatal("original discovered passkey cookie did not authenticate exact current tenant, user and session")
	}
	readCookies := currentResponse.Request.Cookies()
	if len(readCookies) != 1 || readCookies[0].Name != cookies[0].Name || readCookies[0].Value != cookies[0].Value {
		t.Fatal("native session read replaced original usernameless passkey cookie custody")
	}
	if _, err := fmt.Fprintln(os.Stdout, "identitytest passkey discoverable login verified"); err != nil {
		t.Fatal("usernameless passkey login success control delivery failed")
	}
}
