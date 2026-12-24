//go:build integration

package reference_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const referenceOAuthProxyPreviewToolkitBinary = "IDENTITYTEST_REFERENCE_OAUTH_PROXY_PREVIEW_BINARY"

// referenceOAuthProxyPreviewToolkitStarts counts external consumers started,
// so a supplied binary that no proof used fails instead of passing silently.
var referenceOAuthProxyPreviewToolkitStarts atomic.Int64

func TestReferencePostgresOAuthProxyPreviewSigninToolkit(t *testing.T) {
	if os.Getenv(referenceOAuthProxyPreviewToolkitBinary) == "" {
		t.Skip("no isolated identitytest OAuth preview consumer supplied")
	}
	requireReferenceOAuthProxyPreviewToolkitStarted(t)
	TestReferencePostgresOAuthProxyPreviewSignin(t)
}

// requireReferenceOAuthProxyPreviewToolkitStarted fails t at cleanup when the
// external consumer binary is supplied but the test never started it.
func requireReferenceOAuthProxyPreviewToolkitStarted(t *testing.T) {
	t.Helper()
	if os.Getenv(referenceOAuthProxyPreviewToolkitBinary) == "" {
		return
	}
	before := referenceOAuthProxyPreviewToolkitStarts.Load()
	t.Cleanup(func() {
		if !t.Failed() && referenceOAuthProxyPreviewToolkitStarts.Load() == before {
			t.Error("the supplied external OAuth preview consumer never started")
		}
	})
}

// One child owns the original browser from issuance through completion. Private
// response projections let the native parent inspect the same effects without
// issuing a replacement preauth or replaying the successful handoff.
type referenceOAuthProxyPreviewToolkit struct {
	owner           *testing.T
	command         *exec.Cmd
	cancel          context.CancelFunc
	stdin           io.WriteCloser
	encoder         *json.Encoder
	scanner         *bufio.Scanner
	outputDirectory string
	endpoint        *url.URL
	preauthCookies  []*http.Cookie
	outputBytes     int
	assertionLine   int
	preauthDone     bool
	waited          bool
}

func startReferenceOAuthProxyPreviewToolkit(t *testing.T, ctx context.Context, base, origin string, observed *http.Response) *referenceOAuthProxyPreviewToolkit {
	t.Helper()
	binary := os.Getenv(referenceOAuthProxyPreviewToolkitBinary)
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(base) || origin != "https://identity.example" ||
		observed == nil || observed.StatusCode != http.StatusOK || observed.TLS == nil || !observed.TLS.HandshakeComplete ||
		len(observed.TLS.VerifiedChains) == 0 || len(observed.TLS.PeerCertificates) == 0 ||
		len(observed.Header.Values("Set-Cookie")) != 0 || len(observed.Header.Values("X-CSRF-Token")) != 0 ||
		observed.TLS.PeerCertificates[0].VerifyHostname("127.0.0.1") != nil {
		t.Fatal("external OAuth preview requires the original anonymous verified loopback graph")
	}
	endpoint, err := url.Parse(base)
	if err != nil {
		t.Fatal("invalid original OAuth preview fixture endpoint")
	}
	outputDirectory, err := os.MkdirTemp(t.TempDir(), "preview-response-")
	if err != nil {
		t.Fatal("cannot allocate private OAuth preview response custody")
	}
	bounded, cancel := context.WithTimeout(ctx, 42*time.Second)
	referenceOAuthProxyPreviewToolkitStarts.Add(1)
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceOAuthProxyPreviewLoopback$", "-test.timeout=41s", "-test.count=1", "-test.v")
	command.Env = []string{"IDENTITYTEST_REFERENCE_OAUTH_PROXY_PREVIEW_STDIN=1"}
	command.Stderr = io.Discard
	command.WaitDelay = time.Second
	stdin, err := command.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal("cannot open private OAuth preview fixture input")
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cancel()
		t.Fatal("cannot open bounded OAuth preview fixture control output")
	}
	state := &referenceOAuthProxyPreviewToolkit{
		owner: t, command: command, cancel: cancel, stdin: stdin, encoder: json.NewEncoder(stdin),
		scanner: bufio.NewScanner(stdout), outputDirectory: outputDirectory, endpoint: endpoint,
	}
	state.scanner.Buffer(make([]byte, 1024), 4096)
	if err := command.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		cancel()
		t.Fatal("cannot start isolated OAuth preview consumer")
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		cancel()
		if !state.waited {
			_ = command.Wait()
			state.waited = true
		}
		_ = stdout.Close()
	})
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: observed.TLS.PeerCertificates[0].Raw})
	input := struct{ Endpoint, PreviewOrigin, Certificate, OutputDirectory string }{base, origin, string(certificate), outputDirectory}
	if err := state.encoder.Encode(input); err != nil {
		t.Fatal("cannot transfer original OAuth preview configuration privately")
	}
	return state
}

func (s *referenceOAuthProxyPreviewToolkit) readControl() bool {
	s.owner.Helper()
	if !s.scanner.Scan() {
		return false
	}
	line := s.scanner.Text()
	s.outputBytes += len(line) + 1
	if s.outputBytes > 16384 {
		s.owner.Fatal("external OAuth preview consumer exceeded its control output bound")
	}
	if location, ok := strings.CutPrefix(strings.TrimSpace(line), "reference_oauth_proxy_preview_test.go:"); ok {
		if digits, _, found := strings.Cut(location, ":"); found && len(digits) <= 4 {
			s.assertionLine, _ = strconv.Atoi(digits)
		}
	}
	return true
}

func (s *referenceOAuthProxyPreviewToolkit) await(marker string) {
	s.owner.Helper()
	for s.readControl() {
		if s.scanner.Text() == marker {
			return
		}
	}
	s.owner.Fatalf("external OAuth preview consumer did not transfer original response custody (child assertion line %d)", s.assertionLine)
}

func (s *referenceOAuthProxyPreviewToolkit) response(name string) (*http.Response, []byte) {
	s.owner.Helper()
	path := filepath.Join(s.outputDirectory, name)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() < 1 || before.Size() > 32768 {
		s.owner.Fatal("invalid private OAuth preview response custody")
	}
	file, err := os.Open(path)
	if err != nil {
		s.owner.Fatal("cannot read original private OAuth preview response")
	}
	defer file.Close()
	opened, statErr := file.Stat()
	wire, readErr := io.ReadAll(io.LimitReader(file, 32769))
	closeErr := file.Close()
	defer clear(wire)
	if statErr != nil || !os.SameFile(before, opened) || readErr != nil || closeErr != nil || len(wire) > 32768 {
		s.owner.Fatal("lost bounded private OAuth preview response custody")
	}
	var result struct {
		Status int
		Header http.Header
		Body   []byte
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || result.Status < 100 || result.Status > 599 || result.Header == nil || len(result.Body) > 16384 {
		s.owner.Fatal("invalid original OAuth preview response projection")
	}
	s.owner.Cleanup(func() { clear(result.Body) })
	// This is explicitly a private projection, not a second HTTPS response or
	// proof of authentication. The child verified the original TLS response;
	// the native parent independently verifies durable identity/session effects.
	return &http.Response{StatusCode: result.Status, Header: result.Header}, result.Body
}

func (s *referenceOAuthProxyPreviewToolkit) preauth(browser *http.Client) (*http.Response, []byte) {
	s.owner.Helper()
	if s.preauthDone || browser == nil || browser.Jar == nil || len(browser.Jar.Cookies(s.endpoint)) != 0 {
		s.owner.Fatal("external OAuth preview requires the one original anonymous browser")
	}
	s.await("identitytest OAuth preview original preauth ready")
	response, body := s.response("preauth.json")
	s.preauthCookies = response.Cookies()
	if response.StatusCode != http.StatusOK || len(s.preauthCookies) != 2 {
		s.owner.Fatal("external OAuth preview failed original preauth issuance")
	}
	browser.Jar.SetCookies(s.endpoint, s.preauthCookies)
	s.preauthDone = true
	return response, body
}

func (s *referenceOAuthProxyPreviewToolkit) handoff(browser *http.Client, location string) (*http.Response, []byte) {
	s.owner.Helper()
	if !s.preauthDone || s.waited || browser == nil || browser.Jar == nil || len(location) == 0 || len(location) > 12288 {
		s.owner.Fatal("external OAuth preview lost its original handoff selection")
	}
	current := browser.Jar.Cookies(s.endpoint)
	if len(current) != len(s.preauthCookies) {
		s.owner.Fatal("intervening preview operations changed original browser custody")
	}
	for _, original := range s.preauthCookies {
		matched := false
		for _, cookie := range current {
			matched = matched || cookie.Name == original.Name && cookie.Value == original.Value
		}
		if !matched {
			s.owner.Fatal("intervening preview operations rotated original flow or device custody")
		}
	}
	if s.encoder.Encode(struct{ Location string }{location}) != nil || s.stdin.Close() != nil {
		s.owner.Fatal("cannot transfer unchanged original production handoff privately")
	}
	s.await("identitytest OAuth preview original handoff verified")
	for s.readControl() {
	}
	err := s.command.Wait()
	s.waited = true
	s.cancel()
	if err != nil || s.scanner.Err() != nil {
		s.owner.Fatalf("external OAuth preview consumer failed after its original handoff (child assertion line %d)", s.assertionLine)
	}
	response, body := s.response("handoff.json")
	if response.StatusCode != http.StatusNoContent || len(body) != 0 || len(response.Cookies()) != 3 {
		s.owner.Fatal("external OAuth preview did not preserve original native session delivery")
	}
	browser.Jar.SetCookies(s.endpoint, response.Cookies())
	s.owner.Log("external verified HTTPS consumer passed: original OAuth preview preauth and handoff")
	return response, body
}
