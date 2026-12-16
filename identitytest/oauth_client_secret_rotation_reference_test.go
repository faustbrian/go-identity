package identitytest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestOAuthClientSecretRotationReferenceLoopback borrows only a selected native
// parent's genuine ordinary browser and managed confidential registration via
// private stdin. The parent owns provisioning, policy and durable observations.
// This positive-overlap consumer performs the original public rotation, then
// waits for the parent's acknowledgement of its actual native registry and
// old/new Basic assertions before explicit original-input recovery. Native
// responses transfer only through inherited private FD3, never logs or files.
// The parent alone consumes the successor secret for its native assertions.
func TestOAuthClientSecretRotationReferenceLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_CLIENT_SECRET_ROTATION_STDIN") != "1" {
		t.Skip("no isolated Reference managed-client rotation fixture supplied")
	}
	var fixture struct {
		Origin, ReferenceOrigin, Certificate, CSRF, IdempotencyKey, ClientID string
		Version, OverlapMicroseconds                                         uint64
		Cookie                                                               *http.Cookie
	}
	// One bounded fixture plus one small acknowledgement share this private
	// stream. Do not wait for EOF before first issuance: the parent keeps stdin
	// open until its first-response native assertions have actually passed.
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 16416))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&fixture) != nil || fixture.OverlapMicroseconds == 0 || fixture.OverlapMicroseconds > 86400000000 {
		t.Fatal("invalid bounded private rotation fixture")
	}
	resultPipe := os.NewFile(3, "private-rotation-response")
	if resultPipe == nil {
		t.Fatal("missing private native rotation response pipe")
	}
	t.Cleanup(func() { _ = resultPipe.Close() })
	if info, err := resultPipe.Stat(); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("native rotation response requires an inherited private pipe")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) || fixture.Cookie == nil || fixture.Cookie.Valid() != nil || fixture.Cookie.Name != "__Host-session" || fixture.Cookie.Value == "" || fixture.Cookie.Path != "/" || fixture.Cookie.Domain != "" || !fixture.Cookie.Secure || !fixture.Cookie.HttpOnly || fixture.Cookie.Partitioned || fixture.Cookie.MaxAge < 0 {
		t.Fatal("invalid original rotation browser or loopback trust")
	}
	if _, err := session.ParseToken(fixture.Cookie.Value); err != nil {
		t.Fatal("invalid original ordinary browser credential")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot adopt original rotation browser")
	}
	jar.SetCookies(origin, []*http.Cookie{fixture.Cookie})
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		DisableKeepAlives: true, MaxConnsPerHost: 1,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second}
	request := identitytest.OAuthClientSecretRotationRequest{
		Client: client, Origin: fixture.Origin, ReferenceOrigin: fixture.ReferenceOrigin, CSRF: fixture.CSRF,
		IdempotencyKey: fixture.IdempotencyKey, ClientID: fixture.ClientID, Version: fixture.Version, OverlapMicroseconds: fixture.OverlapMicroseconds,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	var commandID string
	var predecessor time.Time
	var successor string
	for attempt := range 2 {
		if attempt > 0 {
			var acknowledgement struct{ Proceed bool }
			if decoder.Decode(&acknowledgement) != nil || !acknowledgement.Proceed || decoder.Decode(new(any)) != io.EOF {
				t.Fatal("original-input recovery requires the parent's completed native assertions")
			}
		}
		response, callErr := identitytest.IdentitytestOAuthClientSecretRotation(t, ctx, request)
		if response != nil && response.Body != nil {
			defer response.Body.Close()
		}
		if callErr != nil || response == nil || response.Body == nil || response.StatusCode != http.StatusOK || response.ProtoMajor != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.GetBody != nil || response.Request.Header.Get("Idempotency-Key") != fixture.IdempotencyKey || response.Request.Header.Get("X-CSRF-Token") != fixture.CSRF || response.Request.Header.Get("Origin") != fixture.ReferenceOrigin {
			t.Fatal("rotation lost original keyed browser or verified native response")
		}
		if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Pragma") != "no-cache" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("rotation lost native no-store custody")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		defer clear(body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 16384 {
			t.Fatal("rotation native response incomplete or unbounded")
		}
		for _, forbidden := range []string{fixture.Cookie.Value, fixture.CSRF, fixture.IdempotencyKey} {
			if bytes.Contains(body, []byte(forbidden)) {
				t.Fatal("rotation disclosed original browser custody")
			}
		}
		var result struct {
			Client struct {
				ID      string `json:"id"`
				Version uint64 `json:"version"`
				Public  bool   `json:"public"`
				Method  string `json:"authenticationMethod"`
			} `json:"client"`
			Completion struct {
				Outcome   string `json:"outcome"`
				CommandID string `json:"commandID"`
				Replayed  bool   `json:"replayed"`
			} `json:"completion"`
			Expires time.Time `json:"predecessorExpiresAt"`
			Secret  string    `json:"clientSecret"`
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil || json.Unmarshal(body, &result) != nil || result.Client.ID != fixture.ClientID || result.Client.Version != fixture.Version+1 || result.Client.Public || result.Client.Method != "client_secret_basic" || result.Completion.Outcome != "committed" || result.Completion.CommandID == "" || result.Completion.Replayed != (attempt > 0) || result.Expires.IsZero() {
			t.Fatal("rotation lost native successor metadata or committed completion")
		}
		if attempt == 0 {
			if len(fields) != 4 || result.Secret == "" {
				t.Fatal("fresh native rotation did not reveal its one-time successor")
			}
			commandID, predecessor, successor = result.Completion.CommandID, result.Expires, result.Secret
		} else if len(fields) != 3 || fields["clientSecret"] != nil || result.Secret != "" || bytes.Contains(body, []byte(successor)) || result.Completion.CommandID != commandID || !result.Expires.Equal(predecessor) {
			t.Fatal("original-input recovery redisclosed successor or changed rotation")
		}
		cookies := jar.Cookies(origin)
		if len(cookies) != 1 || cookies[0].Name != fixture.Cookie.Name || cookies[0].Value != fixture.Cookie.Value {
			t.Fatal("rotation replaced original ordinary browser")
		}
		frame, err := json.Marshal(struct {
			StatusCode int
			Header     http.Header
			Body       []byte
		}{response.StatusCode, response.Header, body})
		defer func() { clear(frame) }()
		if err != nil || len(frame) > 32768 {
			t.Fatal("native rotation response exceeds private transfer bound")
		}
		frame = append(frame, '\n')
		written, writeErr := resultPipe.Write(frame)
		if writeErr != nil || written != len(frame) {
			t.Fatal("cannot transfer complete original rotation response privately")
		}
	}
	t.Log("identitytest original managed client secret rotation and no-repeat disclosure verified")
}
