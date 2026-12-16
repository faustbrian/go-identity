package identitytest_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceOAuthProxyPreviewLoopback keeps one original browser across the
// genuine preauth and handoff. The parent owns trusted Start, provider exchange,
// production callback, native source/one-use/session checks and strict logout.
func TestReferenceOAuthProxyPreviewLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_PROXY_PREVIEW_STDIN") != "1" {
		t.Skip("no isolated Reference OAuth proxy preview fixture supplied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	const inputLimit = 32768
	reader := bufio.NewReaderSize(os.Stdin, inputLimit+1)
	readFrame := func(target any) {
		t.Helper()
		wire, err := reader.ReadSlice('\n')
		defer clear(wire)
		if err != nil || len(wire) < 2 || len(wire) > inputLimit {
			t.Fatal("invalid bounded private OAuth preview input frame")
		}
		decoder := json.NewDecoder(bytes.NewReader(wire))
		decoder.DisallowUnknownFields()
		if decoder.Decode(target) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("invalid original OAuth preview fixture frame")
		}
	}
	var fixture struct{ Endpoint, PreviewOrigin, Certificate, OutputDirectory string }
	readFrame(&fixture)
	endpoint, err := url.Parse(fixture.Endpoint)
	if err != nil || len(fixture.Endpoint) > 256 || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Hostname() != "127.0.0.1" ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.Opaque != "" || endpoint.String() != fixture.Endpoint ||
		fixture.PreviewOrigin != "https://identity.example" || !filepath.IsAbs(fixture.OutputDirectory) {
		t.Fatal("invalid configured original OAuth preview listener")
	}
	port, err := strconv.Atoi(endpoint.Port())
	if err != nil || port < 1 || port > 65535 || endpoint.Host != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatal("noncanonical OAuth preview loopback listener")
	}
	directory, err := os.Lstat(fixture.OutputDirectory)
	if err != nil || !directory.IsDir() || directory.Mode().Perm() != 0700 {
		t.Fatal("OAuth preview response custody requires the parent's private directory")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original OAuth preview fixture trust")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13}, Protocols: protocols,
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create the isolated original OAuth preview browser")
	}
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	readResponse := func(response *http.Response, callErr error, path string, status int) []byte {
		t.Helper()
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != status || response.TLS == nil ||
			!response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.ProtoMajor != 1 ||
			response.Request == nil || response.Request.URL == nil || response.Request.URL.String() != fixture.Endpoint+path ||
			response.Request.Method != http.MethodPost || response.Request.Host != "identity.example" ||
			response.Request.Header.Get("Origin") != fixture.PreviewOrigin || response.Request.GetBody != nil ||
			response.Request.Header.Get("Authorization") != "" || response.Request.Header.Get("Idempotency-Key") != "" ||
			response.Request.Header.Get("X-CSRF-Token") != "" || response.Request.Header.Get("Referer") != "" ||
			response.Header.Get("Location") != "" || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("OAuth preview helper lost the original native response or browser request custody")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 16384 {
			clear(body)
			t.Fatal("cannot read bounded original OAuth preview response")
		}
		return body
	}
	writeResponse := func(name string, response *http.Response, body []byte) {
		t.Helper()
		wire, err := json.Marshal(struct {
			Status int
			Header http.Header
			Body   []byte
		}{response.StatusCode, response.Header, body})
		defer clear(wire)
		if err != nil || len(wire) > 32768 {
			t.Fatal("original OAuth preview response exceeds private custody bound")
		}
		file, err := os.OpenFile(filepath.Join(fixture.OutputDirectory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("cannot acquire exclusive private OAuth preview response custody")
		}
		written, writeErr := file.Write(wire)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil || written != len(wire) {
			t.Fatal("cannot transfer bounded original OAuth preview response custody")
		}
	}

	preauth, callErr := identitytest.IdentitytestOAuthProxyPreviewPreauth(t, ctx, identitytest.OAuthProxyPreviewPreauthRequest{
		Client: client, Origin: fixture.Endpoint, PreviewOrigin: fixture.PreviewOrigin, Remember: new(false),
	})
	preauthBody := readResponse(preauth, callErr, "/v1/session/preauth-issue", http.StatusOK)
	defer clear(preauthBody)
	var issued struct {
		Issued        bool                          `json:"issued"`
		FlowID        identity.PreAuthTransactionID `json:"flowID"`
		CommitOutcome string                        `json:"commitOutcome"`
		Error         string                        `json:"error"`
	}
	if json.Unmarshal(preauthBody, &issued) != nil || !issued.Issued || issued.CommitOutcome != "committed" || issued.Error != "" {
		t.Fatal("external OAuth preview preauth did not commit its original flow")
	}
	if _, err := identity.ParsePreAuthTransactionID(string(issued.FlowID)); err != nil {
		t.Fatal("external OAuth preview preauth disclosed no canonical original flow")
	}
	cookies := preauth.Cookies()
	if len(cookies) != 2 || len(preauth.Request.Cookies()) != 0 || len(jar.Cookies(endpoint)) != 2 {
		t.Fatal("original OAuth preview browser did not retain exactly flow and device custody")
	}
	for _, cookie := range cookies {
		if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.Value == "" {
			t.Fatal("original OAuth preview issuance changed native cookie protection")
		}
	}
	writeResponse("preauth.json", preauth, preauthBody)
	if _, err := fmt.Fprintln(os.Stdout, "identitytest OAuth preview original preauth ready"); err != nil {
		t.Fatal("cannot signal original OAuth preview preauth custody")
	}

	var handoff struct{ Location string }
	readFrame(&handoff)
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatal("OAuth preview requires exactly two bounded original frames and closed stdin")
	}
	completed, callErr := identitytest.IdentitytestOAuthProxyPreviewHandoff(t, ctx, identitytest.OAuthProxyPreviewHandoffRequest{
		Client: client, Origin: fixture.Endpoint, PreviewOrigin: fixture.PreviewOrigin, FlowID: issued.FlowID, Location: handoff.Location,
	})
	completeBody := readResponse(completed, callErr, "/oauth2/preview/complete", http.StatusNoContent)
	defer clear(completeBody)
	if len(completeBody) != 0 || len(completed.Cookies()) != 3 || len(completed.Request.Cookies()) != 2 || len(jar.Cookies(endpoint)) != 3 {
		t.Fatal("original OAuth preview handoff changed flow, device or native session delivery")
	}
	var expiredFlow, deliveredSession, deliveredCSRF bool
	for _, cookie := range completed.Cookies() {
		if !cookie.Secure || cookie.Path != "/" || cookie.Domain != "" {
			t.Fatal("native preview completion changed original host-cookie scope")
		}
		switch cookie.Name {
		case "__Host-identity_flow":
			expiredFlow = cookie.MaxAge < 0 && cookie.Value == ""
		case "__Host-identity_csrf":
			_, err := session.ParseCSRFToken(cookie.Value)
			deliveredCSRF = err == nil && !cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode && cookie.MaxAge == 0 && cookie.Expires.IsZero()
		default:
			_, err := session.ParseToken(cookie.Value)
			deliveredSession = err == nil && cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode && cookie.MaxAge == 0 && cookie.Expires.IsZero()
		}
	}
	if !expiredFlow || !deliveredSession || !deliveredCSRF {
		t.Fatal("native preview completion lost the original browser-session remember choice")
	}
	writeResponse("handoff.json", completed, completeBody)
	if _, err := fmt.Fprintln(os.Stdout, "identitytest OAuth preview original handoff verified"); err != nil {
		t.Fatal("cannot signal original native OAuth preview completion custody")
	}
}
