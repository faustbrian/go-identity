//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const referenceOAuthClientSecretRotationBinary = "IDENTITYTEST_REFERENCE_OAUTH_CLIENT_SECRET_ROTATION_BINARY"

// This separately selected test preserves the full direct-caller test. The
// genuine native parent still provisions its client/session and performs every
// durable, old/new Basic, overlap and original-receipt assertion itself.
func TestReferencePostgresManagedConfidentialOIDCClientRotateSecretToolkitHTTPS(t *testing.T) {
	if os.Getenv(referenceOAuthClientSecretRotationBinary) == "" {
		t.Skip("no isolated identitytest rotation consumer supplied")
	}
	TestReferencePostgresManagedConfidentialOIDCClientRotateSecretHTTPS(t)
}

// A single external test process owns the same original browser jar across the
// first public request and the explicitly acknowledged original-input replay.
// Unlike the original HTTPS responses, transferred responses have no TLS or
// Request field; the child proves genuine verified TLS before private transfer.
type referenceOAuthClientSecretRotationToolkit struct {
	owner     *testing.T
	command   *exec.Cmd
	cancel    context.CancelFunc
	stdin     io.WriteCloser
	input     *json.Encoder
	result    *os.File
	responses *json.Decoder
	fixture   []byte
	output    referenceAdminInventoryOutput
	attempt   int
	waited    bool
}

func startReferenceOAuthClientSecretRotationToolkit(t *testing.T, ctx context.Context, client *http.Client, origin string, cookies []*http.Cookie, csrf, key, clientID string, version, overlap uint64) *referenceOAuthClientSecretRotationToolkit {
	t.Helper()
	binary := os.Getenv(referenceOAuthClientSecretRotationBinary)
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(origin) || client == nil || len(cookies) == 0 || csrf == "" || key == "" || clientID == "" || version == 0 || overlap == 0 || overlap > 86400000000 {
		t.Fatal("external rotation requires the genuine positive-overlap native fixture")
	}
	var ordinary *http.Cookie
	for _, cookie := range cookies {
		if cookie != nil && cookie.Name == "__Host-session" {
			if ordinary != nil {
				t.Fatal("ambiguous original rotation browser")
			}
			ordinary = cookie
		}
	}
	if ordinary == nil || ordinary.Valid() != nil || ordinary.Value == "" || !ordinary.Secure || !ordinary.HttpOnly || ordinary.Domain != "" || ordinary.Path != "/" {
		t.Fatal("invalid original rotation browser")
	}
	// Obtain the listener certificate from an actual successful ordinary native
	// session read, rather than fabricating TLS evidence on a pipe response.
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	observation, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct original rotation session observation")
	}
	observation.AddCookie(ordinary)
	observed, err := browser.Do(observation)
	if err != nil || observed == nil || observed.Body == nil {
		t.Fatal("cannot observe genuine rotation browser")
	}
	defer observed.Body.Close()
	wire, readErr := io.ReadAll(io.LimitReader(observed.Body, 16385))
	defer clear(wire)
	var current struct {
		Authenticated bool
		Principal     *struct{ TenantID, UserID string }
		Session       *struct{ ID string }
	}
	if readErr != nil || len(wire) > 16384 || json.Unmarshal(wire, &current) != nil || observed.StatusCode != http.StatusOK || !current.Authenticated || current.Principal == nil || current.Principal.TenantID == "" || current.Principal.UserID == "" || current.Session == nil || current.Session.ID == "" || observed.TLS == nil || !observed.TLS.HandshakeComplete || len(observed.TLS.VerifiedChains) == 0 || len(observed.TLS.PeerCertificates) == 0 || len(observed.Header.Values("Set-Cookie")) != 0 || observed.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("rotation browser observation lost genuine current session or verified listener trust")
	}
	certificate := observed.TLS.PeerCertificates[0]
	if certificate == nil || certificate.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("external rotation requires original verified loopback certificate")
	}
	_ = observed.Body.Close()
	input := struct {
		Origin, ReferenceOrigin, Certificate, CSRF, IdempotencyKey, ClientID string
		Version, OverlapMicroseconds                                         uint64
		Cookie                                                               *http.Cookie
	}{origin, origin, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})), csrf, key, clientID, version, overlap, ordinary}
	fixture, err := json.Marshal(input)
	t.Cleanup(func() { clear(fixture) })
	if err != nil || len(fixture) > 16384 {
		t.Fatal("original rotation fixture exceeds private transfer bound")
	}
	bounded, cancel := context.WithTimeout(ctx, 22*time.Second)
	t.Cleanup(cancel)
	result, writer, err := os.Pipe()
	if err != nil {
		t.Fatal("cannot open private rotation response pipe")
	}
	t.Cleanup(func() { _ = result.Close(); _ = writer.Close() })
	command := exec.CommandContext(bounded, binary, "-test.run=^TestOAuthClientSecretRotationReferenceLoopback$", "-test.count=1", "-test.timeout=21s", "-test.v")
	command.Env = []string{"IDENTITYTEST_REFERENCE_OAUTH_CLIENT_SECRET_ROTATION_STDIN=1", "GOMAXPROCS=2"}
	command.ExtraFiles = []*os.File{writer}
	command.WaitDelay = time.Second
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal("cannot open private rotation fixture input")
	}
	state := &referenceOAuthClientSecretRotationToolkit{owner: t, command: command, cancel: cancel, stdin: stdin, input: json.NewEncoder(stdin), result: result, responses: json.NewDecoder(io.LimitReader(result, 65537)), fixture: fixture}
	state.responses.DisallowUnknownFields()
	command.Stdout, command.Stderr = &state.output, io.Discard
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = result.Close()
		cancel()
		if command.Process != nil && !state.waited {
			_ = command.Wait()
			state.waited = true
		}
		clear(state.output.data[:])
	})
	if err := command.Start(); err != nil {
		t.Fatal("cannot start isolated rotation consumer")
	}
	_ = writer.Close()
	return state
}

func (s *referenceOAuthClientSecretRotationToolkit) post() *http.Response {
	s.owner.Helper()
	if s.attempt > 1 {
		s.owner.Fatal("external rotation permits only original issue and explicit original-input recovery")
	}
	if s.attempt == 0 {
		// Do not permit the child's first request until the native parent's
		// original before-time has been captured immediately before post().
		if err := s.input.Encode(json.RawMessage(s.fixture)); err != nil {
			s.owner.Fatal("cannot transfer original rotation fixture privately")
		}
		clear(s.fixture)
		s.fixture = nil
	} else {
		// The native caller invokes post a second time only after its complete
		// first-response registry, successor/predecessor Basic and overlap checks.
		if err := s.input.Encode(struct{ Proceed bool }{true}); err != nil {
			s.owner.Fatal("cannot acknowledge completed native rotation assertions")
		}
		_ = s.stdin.Close()
	}
	var native struct {
		StatusCode int
		Header     http.Header
		Body       []byte
	}
	if s.responses.Decode(&native) != nil || native.StatusCode != http.StatusOK || native.Header == nil || len(native.Body) == 0 || len(native.Body) > 16384 {
		clear(native.Body)
		s.owner.Fatal("external rotation did not transfer bounded original native response")
	}
	s.owner.Cleanup(func() { clear(native.Body) })
	s.attempt++
	if s.attempt == 2 {
		if s.responses.Decode(new(any)) != io.EOF {
			s.owner.Fatal("external rotation transferred unexpected extra response data")
		}
		err := s.command.Wait()
		s.waited = true
		if err != nil || s.command.ProcessState == nil || !s.command.ProcessState.Success() || s.output.overflow || !bytes.Contains(s.output.data[:s.output.length], []byte("identitytest original managed client secret rotation and no-repeat disclosure verified")) {
			s.owner.Fatal("external rotation consumer failed its original-input recovery contract")
		}
		_ = s.result.Close()
		s.cancel()
	}
	return &http.Response{StatusCode: native.StatusCode, Header: native.Header, Body: io.NopCloser(bytes.NewReader(native.Body))}
}
