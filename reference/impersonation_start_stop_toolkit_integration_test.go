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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const referenceImpersonationStartStopToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_IMPERSONATION_START_STOP_BINARY"

// referenceImpersonationToolkitStartAttempts is how many Start requests the
// external start phase sends: the original and one same-key repeat. Each
// consumes one of the actor's shared Start attempts.
const referenceImpersonationToolkitStartAttempts = 2

type referenceImpersonationStartStopToolkit struct {
	binary                                                string
	started, stopped                                      bool
	grantID, targetID, actorID, sessionID, sessionVersion string
}

func TestReferencePostgresImpersonationStartStopToolkit(t *testing.T) {
	binary := os.Getenv(referenceImpersonationStartStopToolkitBinaryEnv)
	if binary == "" {
		t.Skip("no isolated approved-grant browser toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("external impersonation toolkit requires an absolute test binary path")
	}
	witness := &referenceImpersonationStartStopToolkit{binary: binary}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, impersonation: true,
		impersonationToolkit: witness,
	}, true)
	if !witness.started || !witness.stopped {
		t.Fatal("genuine native approved-grant journey did not invoke both published consumer phases")
	}
}

// The existing fixture substitutes these two calls only for its original Start
// and Stop HTTP invocations. Its own native grant/receipt, active-use, repeat,
// child-terminal and unchanged-parent assertions still run between/after them.
// No additional account, grant, authority owner or Reference graph is created.
func (w *referenceImpersonationStartStopToolkit) start(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, grantID, key string, target identity.UserID) (*http.Response, []byte) {
	t.Helper()
	if w == nil || w.started || w.stopped || grantID == "" || key == "" || target == "" || len(cookies) != 1 {
		t.Fatal("external original Start requires its exact approved grant and ordered native browser phase")
	}
	input := w.observeOriginal(t, ctx, client, base, origin, cookies)
	input.Phase, input.CSRF, input.GrantID, input.TargetID, input.RequestKey = "start", csrf, grantID, string(target), key
	response, body := w.run(t, ctx, input)
	w.started = true
	w.grantID, w.targetID, w.actorID, w.sessionID, w.sessionVersion = grantID, input.TargetID, input.ActorID, input.SessionID, input.SessionVersion
	return response, body
}

func (w *referenceImpersonationStartStopToolkit) stop(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, childCSRF string) (*http.Response, []byte) {
	t.Helper()
	if w == nil || !w.started || w.stopped || len(cookies) != 3 || childCSRF == "" {
		t.Fatal("external original Stop requires the retained native child pair and prior Start phase")
	}
	input := w.observeOriginal(t, ctx, client, base, origin, cookies)
	if input.ActorID != w.actorID || input.SessionID != w.sessionID || input.SessionVersion != w.sessionVersion || len(input.ChildSetCookies) != 2 {
		t.Fatal("external Stop lost the same original native parent and child custody")
	}
	input.Phase, input.CSRF, input.GrantID, input.TargetID = "stop", childCSRF, w.grantID, w.targetID
	response, body := w.run(t, ctx, input)
	w.stopped = true
	return response, body
}

type referenceImpersonationStartStopInput struct {
	Phase, Origin, Certificate, SigninSetCookie, CSRF string
	SessionID, SessionVersion, TenantID, ActorID      string
	GrantID, TargetID, RequestKey                     string
	ChildSetCookies                                   []string
}

func (w *referenceImpersonationStartStopToolkit) observeOriginal(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie) referenceImpersonationStartStopInput {
	t.Helper()
	if !filepath.IsAbs(w.binary) || client == nil || base != origin || !referenceAdminInventoryLoopbackOrigin(origin) {
		t.Fatal("external impersonation requires the genuine verified loopback browser")
	}
	input := referenceImpersonationStartStopInput{Origin: origin}
	var parent *http.Cookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Raw == "" {
			t.Fatal("external impersonation lost original native Set-Cookie custody")
		}
		if cookie.Name == "__Host-identity_impersonation" || cookie.Name == "__Host-identity_impersonation_csrf" {
			input.ChildSetCookies = append(input.ChildSetCookies, cookie.Raw)
			continue
		}
		if parent != nil {
			t.Fatal("external impersonation requires one distinct ordinary parent cookie")
		}
		parent = cookie
		input.SigninSetCookie = cookie.Raw
	}
	if parent == nil {
		t.Fatal("external impersonation omitted the original ordinary parent")
	}
	// This real authenticated GET obtains trust and parent identity from the
	// existing listener. It does not construct an authentication response.
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe genuine parent before external impersonation")
	}
	request.AddCookie(parent)
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original impersonation parent observation did not return a genuine response")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(body)
	var observed struct {
		Authenticated bool
		Principal     *struct{ TenantID, UserID string }
		Session       *struct{ ID string }
	}
	if readErr != nil || closeErr != nil || len(body) > 8192 || json.Unmarshal(body, &observed) != nil || !observed.Authenticated || observed.Principal == nil || observed.Principal.TenantID != string(otpTenant) || observed.Principal.UserID == "" || observed.Session == nil || observed.Session.ID == "" ||
		response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external impersonation parent was not genuinely authenticated at the original listener")
	}
	input.SessionVersion = response.Header.Get("X-Session-Version")
	if version, err := strconv.ParseUint(input.SessionVersion, 10, 64); err != nil || version == 0 || strconv.FormatUint(version, 10) != input.SessionVersion {
		t.Fatal("original native parent omitted its canonical current session version")
	}
	input.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw}))
	input.SessionID, input.TenantID, input.ActorID = observed.Session.ID, observed.Principal.TenantID, observed.Principal.UserID
	return input
}

func (w *referenceImpersonationStartStopToolkit) run(t *testing.T, ctx context.Context, input referenceImpersonationStartStopInput) (*http.Response, []byte) {
	t.Helper()
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 24576 {
		t.Fatal("invalid bounded private impersonation fixture envelope")
	}
	bounded, cancel := context.WithTimeout(ctx, 19*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, w.binary, "-test.run=^TestReferenceImpersonationStartStopLoopback$", "-test.count=1", "-test.timeout=17s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_IMPERSONATION_START_STOP_STDIN=1", "GOMAXPROCS=2"}
	child.Stdin = bytes.NewReader(wire)
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	child.Stdout = &output
	if err := child.Run(); err != nil || output.overflow {
		t.Fatal("isolated native impersonation consumer did not complete successfully within bounds")
	}
	var payload []byte
	for line := range bytes.Lines(output.data[:output.length]) {
		encoded, selected := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest impersonation native response "))
		if !selected {
			continue
		}
		if payload != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(24576) {
			t.Fatal("ambiguous or oversized private native impersonation observation")
		}
		payload, err = base64.RawStdEncoding.Strict().DecodeString(string(encoded))
		if err != nil || len(payload) == 0 || len(payload) > 24576 {
			t.Fatal("invalid private native impersonation observation encoding")
		}
	}
	defer clear(payload)
	var result struct {
		StatusCode int
		Headers    http.Header
		Body       []byte
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.StatusCode != http.StatusOK || len(result.Body) == 0 || len(result.Body) > 16384 || !json.Valid(result.Body) || len(result.Headers) != 4 ||
		result.Headers.Get("Content-Type") != "application/json" || result.Headers.Get("Cache-Control") != "no-store" || result.Headers.Get("X-Content-Type-Options") != "nosniff" || len(result.Headers.Values("Set-Cookie")) != 2 {
		clear(result.Body)
		t.Fatal("child omitted the exact bounded original native impersonation response")
	}
	for name := range result.Headers {
		if name != "Content-Type" && name != "Cache-Control" && name != "X-Content-Type-Options" && name != "Set-Cookie" {
			clear(result.Body)
			t.Fatal("child introduced an unselected response header")
		}
	}
	// This is only the observed native transport projection, not a reconstructed
	// signin or authentication proof. The caller still verifies native authority
	// and exact durable effects; no TLS or Request evidence is fabricated here.
	return &http.Response{StatusCode: result.StatusCode, Header: result.Headers, Body: http.NoBody}, result.Body
}
