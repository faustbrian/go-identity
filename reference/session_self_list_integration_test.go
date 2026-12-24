//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresSelfSessionList(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionSelfDeviceList: true})
}

// Test-only subprocess bridge. Reference does not import identitytest.
func assertExternalSessionDeviceInventoryConsumer(t *testing.T, ctx context.Context, server *httptest.Server) {
	t.Helper()
	assertExternalPasswordSessionConsumer(t, ctx, server, "IDENTITYTEST_REFERENCE_SESSION_DEVICES_BINARY",
		"^TestReferenceSessionDeviceInventoryLoopback$", "IDENTITYTEST_REFERENCE_SESSION_DEVICES_STDIN=1", "identitytest self-device inventory verified")
	assertExternalPasswordSessionConsumer(t, ctx, server, "IDENTITYTEST_REFERENCE_PASSWORD_REMEMBER_BINARY",
		"^TestReferencePasswordRememberLoopback$", "IDENTITYTEST_REFERENCE_PASSWORD_REMEMBER_STDIN=1", "identitytest password remember verified")
}

func assertExternalPasswordSessionConsumer(t *testing.T, ctx context.Context, server *httptest.Server, selection, selector, stdinSelection, marker string) {
	t.Helper()
	binary := os.Getenv(selection)
	if binary == "" {
		return
	}
	runExternalPasswordSessionConsumer(t, ctx, binary, selector, stdinSelection, marker, makeExternalPasswordSessionFixture(t, server))
}

type externalPasswordSessionFixture struct {
	Origin, Certificate, Identifier, Password, CookieName string
}

func makeExternalPasswordSessionFixture(t *testing.T, server *httptest.Server) externalPasswordSessionFixture {
	t.Helper()
	if server == nil || server.Certificate() == nil {
		t.Fatal("invalid external password session fixture server")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return externalPasswordSessionFixture{
		server.URL, string(certificate), "registered@example.invalid", "synthetic-registration-password", "__Host-session",
	}
}

func runExternalPasswordSessionConsumer(t *testing.T, ctx context.Context, binary, selector, stdinSelection, marker string, fixture any) {
	t.Helper()
	if !filepath.IsAbs(binary) {
		t.Fatal("invalid external password session consumer selection")
	}
	wire, err := json.Marshal(fixture)
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid isolated password session fixture envelope")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run="+selector, "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), stdinSelection)
	command.Stdin = bytes.NewReader(wire)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	defer clear(output)
	if err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatalf("isolated external password session consumer failed %s: %v\n%s", selector, err, externalConsumerTail(wire, output, stderr.Bytes()))
	}
	t.Log("external verified HTTPS consumer passed:", marker)
}

// externalConsumerTail returns the last lines of a failed consumer's stdout
// and stderr for the test failure, with every fixture value (password,
// certificate, origin, identifier) and every credential-shaped line removed,
// so CI failures are diagnosable without a local rerun.
func externalConsumerTail(fixture, stdout, stderr []byte) string {
	const maximum = 4096
	var secrets []string
	var values map[string]any
	if json.Unmarshal(fixture, &values) == nil {
		for _, v := range values {
			if text, ok := v.(string); ok && len(text) >= 4 {
				secrets = append(secrets, text)
			}
		}
	}
	redact := func(raw []byte) string {
		text := redactConsumerCredentials(string(raw))
		for _, secret := range secrets {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
		if len(text) > maximum {
			text = "..." + text[len(text)-maximum:]
		}
		return text
	}
	return "consumer stdout (tail):\n" + redact(stdout) + "\nconsumer stderr (tail):\n" + redact(stderr)
}

// A credential-named field, optionally quoted as in JSON, keeps its name and
// separator; its value, including a Bearer or Basic scheme and its token, is
// removed. Names may carry prefixes or underscores (access_token, x-api-key).
var consumerCredentialField = regexp.MustCompile(`(?i)("?[A-Za-z0-9_-]*(?:password|secret|token|cookie|authorization|api[-_]?key)"?\s*[:=]\s*)("[^"]*"|(?:(?:bearer|basic)\s+)?[^\s,;"}]+)`)

// A session cookie pair loses its value; its name is kept only when it is not
// a fixture value, which the caller removes afterwards.
var consumerSessionCookie = regexp.MustCompile(`(?i)((?:__Host-|__Secure-)?[A-Za-z0-9_-]*session[A-Za-z0-9_-]*=)([^\s;,"]+)`)

// A standalone Bearer or Basic credential, and a password, secret or token
// followed only by a space, lose the value too.
var consumerSchemeCredential = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
var consumerSpacedCredential = regexp.MustCompile(`(?i)\b(password|secret|token)\s+[^\s,;"}]+`)

func redactConsumerCredentials(text string) string {
	text = consumerCredentialField.ReplaceAllString(text, "${1}[redacted]")
	text = consumerSessionCookie.ReplaceAllString(text, "${1}[redacted]")
	text = consumerSchemeCredential.ReplaceAllString(text, "$1 [redacted]")
	return consumerSpacedCredential.ReplaceAllString(text, "$1 [redacted]")
}

func proveReferenceSelfDeviceInventoryDisabled(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, workers []deliverypg.WorkerConfig) {
	t.Helper()
	httpSession := *c.HTTPSession
	httpSession.SelfDeviceInventory = false
	c.HTTPSession = &httpSession
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("compose graph with the inventory route disabled", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	work, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, work)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	// Retain the already installed history without rerunning migrations.
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize retained device history", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("disabling inventory removed readiness on the installed history", ready.Failures)
	}
	if bytes.Contains(server.OpenAPI().JSON(), []byte("/v1/session/list")) {
		t.Fatal("disabled inventory route is advertised")
	}
	listener := httptest.NewTLSServer(server.Handler())
	defer listener.Close()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, listener.URL+"/v1/session/list?limit=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	w, err := listener.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Body.Close()
	if w.StatusCode != http.StatusNotFound || len(w.Cookies()) != 0 {
		t.Fatal("disabled inventory route responded", w.StatusCode)
	}
}

type referenceSelfSessionListPolicy struct{}

func (referenceSelfSessionListPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Action == "identity.session.list" && r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

type referenceSelfSessionListDevice struct {
	SessionID  string    `json:"sessionID"`
	Label      string    `json:"label"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Current    bool      `json:"current"`
	Inactive   bool      `json:"inactive"`
}

func proveReferenceSelfSessionList(t *testing.T, ctx context.Context, client *http.Client, base string, original []*http.Cookie, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	endpoint, err := url.Parse(base)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" {
		t.Fatal("self-session list requires the existing fixed HTTPS endpoint")
	}
	if client == nil || fresh == nil || len(original) == 0 {
		t.Fatal("self-session list requires genuine original password-session custody")
	}
	transport := *client
	transport.Jar = nil
	additional, additionalCSRF := fresh()
	if len(additional) == 0 {
		t.Fatal("self-session list requires a second genuine password login")
	}
	credentials := append(append([]*http.Cookie{}, original...), additional...)
	invoke := func(path string, cookies []*http.Cookie) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal("cannot construct self-session HTTPS read", err)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("self-session HTTPS read failed", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" {
			t.Fatal("self-session read violated bounded credential-free response custody")
		}
		for _, cookie := range credentials {
			if cookie.Value != "" && bytes.Contains(payload, []byte(cookie.Value)) {
				t.Fatal("self-session read disclosed original cookie custody")
			}
		}
		if additionalCSRF != "" && bytes.Contains(payload, []byte(additionalCSRF)) {
			t.Fatal("self-session read disclosed synchronizer custody")
		}
		return response.StatusCode, payload
	}
	read := func(cookies []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		status, payload := invoke("/v1/session/get", cookies)
		var observed sessionhttp.GetResponse
		if status != http.StatusOK || json.Unmarshal(payload, &observed) != nil || !observed.Authenticated || observed.Session == nil || observed.Principal == nil || observed.Session.ID == "" || observed.Session.LastActivityAt.IsZero() || observed.Session.ExpiresAt.IsZero() {
			t.Fatal("genuine password session was not authenticated by the existing GET route", status)
		}
		return observed
	}
	originalBefore, additionalBefore := read(original), read(additional)
	if originalBefore.Session.ID == additionalBefore.Session.ID || originalBefore.Principal.UserID == "" || !reflect.DeepEqual(originalBefore.Principal, additionalBefore.Principal) {
		t.Fatal("self-session list requires two independent genuine sessions of the same scoped user")
	}
	expected := map[string]*sessionhttp.Session{
		originalBefore.Session.ID:   originalBefore.Session,
		additionalBefore.Session.ID: additionalBefore.Session,
	}
	listPath := func(cursor string) string {
		query := url.Values{"limit": []string{"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		return "/v1/session/list?" + query.Encode()
	}
	decode := func(payload []byte) ([]referenceSelfSessionListDevice, string) {
		t.Helper()
		var fields map[string]json.RawMessage
		if json.Unmarshal(payload, &fields) != nil || fields["sessions"] == nil || bytes.Equal(fields["sessions"], []byte("null")) || len(fields) < 1 || len(fields) > 2 {
			t.Fatal("self-session page lacks a bounded safe sessions array")
		}
		for name := range fields {
			if name != "sessions" && name != "nextCursor" {
				t.Fatal("self-session page disclosed fields outside its safe projection")
			}
		}
		var devices []referenceSelfSessionListDevice
		var objects []map[string]json.RawMessage
		if json.Unmarshal(fields["sessions"], &devices) != nil || json.Unmarshal(fields["sessions"], &objects) != nil || len(devices) > 1 {
			t.Fatal("self-session page exceeded the requested limit or changed its safe shape")
		}
		for i, device := range devices {
			if len(objects[i]) != 6 {
				t.Fatal("self-session device disclosed fields outside safe metadata")
			}
			for _, name := range []string{"sessionID", "label", "lastSeenAt", "expiresAt", "current", "inactive"} {
				if objects[i][name] == nil || bytes.Equal(objects[i][name], []byte("null")) {
					t.Fatal("self-session device omitted required safe metadata")
				}
			}
			observed, own := expected[device.SessionID]
			if !own || device.Label != "" || !device.LastSeenAt.Equal(observed.LastActivityAt) || !device.ExpiresAt.Equal(observed.ExpiresAt) || device.Current != (device.SessionID == originalBefore.Session.ID) || device.Inactive {
				t.Fatal("self-session list changed scope, current-session identity or original activity metadata")
			}
		}
		var cursor string
		if raw, present := fields["nextCursor"]; present {
			if bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, &cursor) != nil {
				t.Fatal("self-session page returned a non-string cursor")
			}
		}
		if cursor != "" {
			decoded, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
			if err != nil || len(cursor) > 216 || len(decoded) < 34 || len(decoded) > 161 || decoded[0] != 1 || base64.RawURLEncoding.EncodeToString(decoded) != cursor {
				t.Fatal("self-session cursor was not bounded canonical native pagination")
			}
		}
		return devices, cursor
	}
	assertDenied := func(payload []byte) {
		t.Helper()
		var fields map[string]json.RawMessage
		if json.Unmarshal(payload, &fields) != nil || fields["error"] == nil || fields["sessions"] != nil || fields["nextCursor"] != nil {
			t.Fatal("denied self-session list disclosed partial metadata or pagination")
		}
	}

	seenSessions, seenCursors := map[string]bool{}, map[string]bool{}
	cursor, complete := "", false
	currentCount := 0
	for pageIndex := 0; pageIndex < 8; pageIndex++ {
		status, payload := invoke(listPath(cursor), original)
		if status != http.StatusOK {
			t.Fatal("authenticated original password cookie could not list its own sessions", status)
		}
		devices, next := decode(payload)
		replayStatus, replay := invoke(listPath(cursor), original)
		if replayStatus != http.StatusOK || !bytes.Equal(payload, replay) {
			t.Fatal("replaying the canonical self-session cursor changed the page or activity")
		}
		for _, device := range devices {
			if seenSessions[device.SessionID] {
				t.Fatal("self-session pagination repeated a session")
			}
			seenSessions[device.SessionID] = true
			if device.Current {
				currentCount++
			}
		}
		if next == "" {
			complete = true
			break
		}
		if seenCursors[next] || next == cursor {
			t.Fatal("self-session pagination did not advance")
		}
		seenCursors[next], cursor = true, next
	}
	if !complete || len(seenSessions) != len(expected) || currentCount != 1 {
		t.Fatal("bounded self-session traversal did not reach both genuine sessions with exactly one current mark")
	}

	unknownUserPath := listPath("") + "&userID=AAAAAAAAAAAAAAAAAAAA_w"
	status, payload := invoke(unknownUserPath, original)
	if status != http.StatusBadRequest {
		t.Fatal("unknown userID was not rejected by the strict self-list envelope", status)
	}
	assertDenied(payload)
	status, payload = invoke(listPath(""), nil)
	if status != http.StatusUnauthorized {
		t.Fatal("self-session list accepted a request without the original password cookie", status)
	}
	assertDenied(payload)
	status, payload = invoke(unknownUserPath, nil)
	if status != http.StatusBadRequest {
		t.Fatal("unknown userID supplied authentication authority without a cookie", status)
	}
	assertDenied(payload)

	originalAfter, additionalAfter := read(original), read(additional)
	if !reflect.DeepEqual(originalBefore.Principal, originalAfter.Principal) || !reflect.DeepEqual(additionalBefore.Principal, additionalAfter.Principal) || !reflect.DeepEqual(originalBefore.Session, originalAfter.Session) || !reflect.DeepEqual(additionalBefore.Session, additionalAfter.Session) {
		t.Fatal("self-session list or cursor replay changed original session activity or lifetime")
	}
}

// A failed consumer's diagnostic tail never carries fixture values or
// credential-shaped text, and stays bounded.
func TestExternalConsumerTailRedactsFixtureAndCredentials(t *testing.T) {
	fixture, err := json.Marshal(externalPasswordSessionFixture{Origin: "https://127.0.0.1:4443", Certificate: "-----BEGIN CERTIFICATE-----abc", Identifier: "registered@example.invalid", Password: "synthetic-registration-password", CookieName: "__Host-session"})
	if err != nil {
		t.Fatal(err)
	}
	// Every credential form sits after the long run, inside the kept tail.
	stdout := []byte(strings.Repeat("x", 8192) + "\n--- FAIL: TestReferenceOAuthUserAPIKeyExchangeLoopback (0.1s)\n" +
		"    x_test.go:10: login with synthetic-registration-password at https://127.0.0.1:4443 failed\n" +
		"    Authorization: Bearer abc.def\n" +
		"    authorization: Basic dXNlcjpwYXNz\n" +
		`    body {"access_token":"tok-json-1","token_type":"Bearer","refresh_token":"tok-json-2"}` + "\n" +
		"    Set-Cookie: __Host-session=cookie-value-1; Path=/; Secure\n" +
		"    sent __Host-session=cookie-value-2 with x-api-key=key-value-1\n" +
		"    retried with Bearer tok-standalone-1 and basic tok-standalone-2\n" +
		"    leaked token tok-spaced-1, secret tok-spaced-2 and password tok-spaced-3\n" +
		"    x_test.go:12: exchange denied 403\nlast line\n")
	stderr := []byte("panic: token=sk_live_1234 for registered@example.invalid\n")
	tail := externalConsumerTail(fixture, stdout, stderr)
	for _, leaked := range []string{"synthetic-registration-password", "registered@example.invalid", "https://127.0.0.1:4443", "abc.def", "dXNlcjpwYXNz", "tok-json-1", "tok-json-2", "cookie-value-1", "cookie-value-2", "key-value-1", "sk_live_1234", "tok-standalone-1", "tok-standalone-2", "tok-spaced-1", "tok-spaced-2", "tok-spaced-3"} {
		if strings.Contains(tail, leaked) {
			t.Fatalf("tail leaked %q:\n%s", leaked, tail)
		}
	}
	for _, kept := range []string{"--- FAIL: TestReferenceOAuthUserAPIKeyExchangeLoopback (0.1s)", "x_test.go:12: exchange denied 403", "last line", "panic:"} {
		if !strings.Contains(tail, kept) {
			t.Fatalf("tail lost %q:\n%s", kept, tail)
		}
	}
	if len(tail) > 2*4096+128 {
		t.Fatalf("tail is unbounded (%d bytes)", len(tail))
	}
}
