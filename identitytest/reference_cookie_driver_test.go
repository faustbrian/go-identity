package identitytest_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceCookieConsumerLoopback is the external process entry point for
// the task-owned Reference runtime described in README.md. It must
// never target a shared application. Only fixture origin, public trust and the
// captured-delivery directory cross the process boundary; no authentication
// state, owner key, password or reconstructed response is accepted as input.
func TestReferenceCookieConsumerLoopback(t *testing.T) {
	originText := os.Getenv("IDENTITYTEST_REFERENCE_ORIGIN")
	trustPath := os.Getenv("IDENTITYTEST_REFERENCE_TRUST_PEM")
	mailPath := os.Getenv("IDENTITYTEST_REFERENCE_MAIL")
	if originText == "" && trustPath == "" && mailPath == "" {
		t.Skip("no task-owned Reference loopback fixture configured")
	}
	if originText == "" || trustPath == "" || mailPath == "" {
		t.Fatal("all three Reference loopback fixture inputs are required")
	}
	origin, err := canonicalReferenceDriverOrigin(originText)
	if err != nil {
		t.Fatal("Reference fixture origin must be canonical HTTPS 127.0.0.1 with an explicit port")
	}
	trustPEM, err := readReferenceDriverTrust(trustPath)
	if err != nil {
		t.Fatal("Reference fixture trust certificate could not be read safely")
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(trustPEM) {
		t.Fatal("Reference fixture trust certificate is invalid")
	}
	mailInfo, err := os.Lstat(mailPath)
	if err != nil || !mailInfo.IsDir() || mailInfo.Mode().Perm()&0077 != 0 {
		t.Fatal("Reference fixture mailbox must be a private task-owned directory")
	}
	mail, err := os.OpenRoot(mailPath)
	if err != nil {
		t.Fatal("Reference fixture mailbox could not be opened")
	}
	t.Cleanup(func() {
		if err := mail.Close(); err != nil {
			t.Error("Reference fixture mailbox did not close")
		}
	})

	// This matches the bounded ordinary client in the existing baseline
	// exercise. Proxy is deliberately nil: fixture traffic cannot use an
	// environment proxy or leave its canonical loopback origin via redirects.
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost:       2,
		MaxIdleConns:          2,
		IdleConnTimeout:       10 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	setupJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("isolated setup jar could not be created")
	}
	client := &http.Client{Transport: transport, Jar: setupJar, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Existing Reference runtime tests use a 40-second complete local profile.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)

	var unique, candidate [32]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal("disposable registration identity could not be generated")
	}
	if _, err := rand.Read(candidate[:]); err != nil {
		t.Fatal("disposable registration password could not be generated")
	}
	address := "identitytest-" + hex.EncodeToString(unique[:16]) + "@example.invalid"
	password := hex.EncodeToString(candidate[:])
	callback := origin.String() + "/confirm"
	flow := issueReferenceDriverPreauth(t, ctx, client, origin, "signup")
	response := postReferenceDriver(t, ctx, client, origin, "/v1/password/signup", map[string]any{
		"flowID": string(flow), "email": address, "password": password, "callbackURL": callback,
	}, hex.EncodeToString(unique[:]))
	var signup struct {
		VerificationRequired bool   `json:"verificationRequired"`
		CommitOutcome        string `json:"commitOutcome"`
		Replayed             bool   `json:"replayed"`
		Error                string `json:"error"`
	}
	if readReferenceConsumerJSON(response, &signup) != nil || response.StatusCode != http.StatusOK || !signup.VerificationRequired || signup.CommitOutcome != "committed" || signup.Replayed || signup.Error != "" || len(response.Cookies()) != 0 {
		t.Fatal("public Reference registration did not commit verification-required signup")
	}

	token, err := waitReferenceDriverVerification(ctx, mail, address, origin)
	if err != nil {
		t.Fatal("public Reference verification delivery was not captured within the fixture budget")
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("verification command could not be generated")
	}
	response = postReferenceDriver(t, ctx, client, origin, "/v1/email/verification-confirm", map[string]string{
		"token": token, "callback": callback, "commandID": string(command),
	}, "")
	var confirmed struct {
		Confirmed     bool               `json:"confirmed"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Replayed      bool               `json:"replayed"`
		Error         string             `json:"error"`
		Address       *struct {
			UserID identity.UserID `json:"userID"`
		} `json:"address"`
	}
	if readReferenceConsumerJSON(response, &confirmed) != nil || response.StatusCode != http.StatusOK || !confirmed.Confirmed || confirmed.CommandID != command || confirmed.CommitOutcome != "committed" || confirmed.Replayed || confirmed.Error != "" || confirmed.Address == nil || confirmed.Address.UserID == "" || len(response.Cookies()) != 0 {
		t.Fatal("public Reference confirmation did not disclose the fresh verified user")
	}

	flow = issueReferenceDriverPreauth(t, ctx, client, origin, "password")
	// Keep this actual response intact, including its body, Request and TLS
	// state. Only the acceptance assertion reads it and adopts its Set-Cookie.
	original := postReferenceDriver(t, ctx, client, origin, "/v1/password/signin", map[string]any{
		"flowID": string(flow), "identifier": address, "password": password, "callbackURL": callback,
	}, "")
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("selected native baseline cookie policy is invalid")
	}
	// This is the trusted fixture tenant in cmd/identity-baseline/policy.go,
	// not a tenant selected from a response or supplied by a runtime caller.
	const baselineTenant identity.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ"
	assertReferenceCookieConsumer(t, ctx, referenceCookieConsumerInput{
		Signin: original, Client: client, CookiePolicy: policy,
		ExpectedTenantID: baselineTenant, ExpectedUserID: confirmed.Address.UserID,
	})
}

func canonicalReferenceDriverOrigin(text string) (*url.URL, error) {
	if len(text) > 256 {
		return nil, errReferenceCookieConsumer
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() != "127.0.0.1" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errReferenceCookieConsumer
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() || u.Host != "127.0.0.1:"+strconv.Itoa(port) || text != u.String() {
		return nil, errReferenceCookieConsumer
	}
	return u, nil
}

func postReferenceDriver(t testing.TB, ctx context.Context, client *http.Client, origin *url.URL, path string, body any, idempotency string) *http.Response {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal("public Reference request could not be encoded")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(encoded))
	if err != nil {
		t.Fatal("public Reference request could not be constructed")
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	if idempotency != "" {
		request.Header.Set("Idempotency-Key", idempotency)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("public Reference HTTPS request failed")
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func issueReferenceDriverPreauth(t testing.TB, ctx context.Context, client *http.Client, origin *url.URL, method string) identity.PreAuthTransactionID {
	t.Helper()
	response := postReferenceDriver(t, ctx, client, origin, "/v1/session/preauth-issue", map[string]string{"method": method}, "")
	var flow struct {
		Issued bool                          `json:"issued"`
		FlowID identity.PreAuthTransactionID `json:"flowID"`
	}
	if readReferenceConsumerJSON(response, &flow) != nil || response.StatusCode != http.StatusOK || !flow.Issued || flow.FlowID == "" {
		t.Fatal("public Reference preauth did not issue its native browser flow")
	}
	return flow.FlowID
}

func waitReferenceDriverVerification(ctx context.Context, mail *os.Root, recipient string, origin *url.URL) (string, error) {
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if bounded.Err() != nil {
			return "", errReferenceCookieConsumer
		}
		directory, err := mail.Open(".")
		if err != nil {
			return "", errReferenceCookieConsumer
		}
		// These are the existing localMailbox limits, not another message store.
		entries, readErr := directory.ReadDir(1025)
		closed := directory.Close()
		if (readErr != nil && readErr != io.EOF) || closed != nil || len(entries) > 1024 {
			return "", errReferenceCookieConsumer
		}
		for _, entry := range entries {
			if bounded.Err() != nil {
				return "", errReferenceCookieConsumer
			}
			if !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			data, err := readReferenceDriverMail(mail, entry.Name())
			var message struct {
				Recipient  string    `json:"recipient"`
				Body       string    `json:"body"`
				ValidUntil time.Time `json:"validUntil"`
			}
			if err != nil || json.Unmarshal(data, &message) != nil {
				return "", errReferenceCookieConsumer
			}
			if message.Recipient != recipient || !message.ValidUntil.After(time.Now()) {
				continue
			}
			link, err := url.Parse(message.Body)
			if err != nil || link.Scheme != "https" || link.Host != origin.Host || link.User != nil || link.Fragment != "" || link.EscapedPath() != "/email/confirm" {
				return "", errReferenceCookieConsumer
			}
			query, err := url.ParseQuery(link.RawQuery)
			tokens := query["token"]
			if err != nil || len(tokens) != 1 || tokens[0] == "" || len(tokens[0]) > 4096 {
				return "", errReferenceCookieConsumer
			}
			return tokens[0], nil
		}
		select {
		case <-bounded.Done():
			return "", errReferenceCookieConsumer
		case <-ticker.C:
		}
	}
}

func readReferenceDriverMail(mail *os.Root, name string) ([]byte, error) {
	before, err := mail.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() < 1 || before.Size() > 8192 {
		return nil, errReferenceCookieConsumer
	}
	file, err := mail.Open(name)
	if err != nil {
		return nil, errReferenceCookieConsumer
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || !opened.Mode().IsRegular() || opened.Mode().Perm()&0077 != 0 {
		return nil, errReferenceCookieConsumer
	}
	data, err := io.ReadAll(io.LimitReader(file, 8193))
	closed := file.Close()
	if err != nil || closed != nil || len(data) > 8192 {
		return nil, errReferenceCookieConsumer
	}
	return data, nil
}

func readReferenceDriverTrust(path string) ([]byte, error) {
	// The native baseline bounds the entire generated credentials document at
	// 32768 bytes; its certificate-only fixture export fits the same envelope.
	const maximum = int64(32768)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maximum {
		return nil, errReferenceCookieConsumer
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errReferenceCookieConsumer
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errReferenceCookieConsumer
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	closed := file.Close()
	if err != nil || closed != nil || int64(len(data)) > maximum {
		return nil, errReferenceCookieConsumer
	}
	return data, nil
}
