package identitytest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestIdentitytestPasskeyMutationUsesVerifiedPhysicalTLSAndConfiguredRP(t *testing.T) {
	const (
		rpOrigin   = "https://identity.example:8444"
		rpHost     = "identity.example:8444"
		cookieName = "__Host-identity"
		cookie     = "synthetic-transport-fixture-cookie"
	)
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: cookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	attributes, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture" {
			// A real TLS Set-Cookie response proves fixture adoption and
			// transport custody only. This is not a native signin or mutation.
			issued := attributes
			issued.Value, issued.MaxAge = cookie, 0
			issued.Expires = time.Time{}
			http.SetCookie(w, &issued)
			return
		}
		token, err := r.Cookie(cookieName)
		if r.TLS == nil || r.Host != rpHost || r.Header.Get("Origin") != rpOrigin ||
			r.Method != http.MethodPost || err != nil || token.Value != cookie ||
			len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") != adminRevokeAllTestProof ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "original-transport-intent" {
			http.Error(w, "unexpected test transport", http.StatusBadRequest)
			return
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
		fields := make(map[string]json.RawMessage)
		if decoder.Decode(&fields) != nil || decoder.Decode(new(any)) != io.EOF ||
			string(fields["phase"]) != `"options"` || string(fields["referenceID"]) != `"original-reference"` ||
			string(fields["expectedVersion"]) != "7" {
			http.Error(w, "unexpected test wire", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/v1/passkey/update":
			if len(fields) != 4 || string(fields["name"]) != `"Fixture rename"` {
				http.Error(w, "unexpected rename intent", http.StatusBadRequest)
				return
			}
		case "/v1/passkey/delete":
			if len(fields) != 3 {
				http.Error(w, "unexpected removal intent", http.StatusBadRequest)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "verified fixture transport")
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	// httptest's own client uses a custom loopback dialer. This test instead
	// exercises the same explicit verified transport accepted by the toolkit.
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := client.Do(request)
	if err != nil {
		t.Fatal("cannot read original fixture TLS response", err)
	}
	defer initial.Body.Close()
	if initial.TLS == nil || len(initial.TLS.VerifiedChains) == 0 {
		t.Fatal("fixture adoption used an unverified TLS response")
	}
	fixture, err := NewSessionFixture(t, initial, policy)
	if err != nil {
		t.Fatal("cannot adopt original ordinary fixture", err)
	}
	update := PasskeyUpdateOptionsRequest{Client: client, Origin: server.URL, ReferenceOrigin: rpOrigin, Session: fixture,
		CSRF: adminRevokeAllTestProof, RequestKey: "original-transport-intent", ReferenceID: "original-reference", ExpectedVersion: 7, Name: "Fixture rename"}
	remove := PasskeyDeleteOptionsRequest{PasskeyDeleteRequest: PasskeyDeleteRequest{Client: client, Origin: server.URL, ReferenceOrigin: rpOrigin,
		Session: fixture, CSRF: adminRevokeAllTestProof, RequestKey: "original-transport-intent", ReferenceID: "original-reference", ExpectedVersion: 7}}
	for _, call := range []struct {
		path string
		send func() (*http.Response, error)
	}{
		{"/v1/passkey/update", func() (*http.Response, error) { return IdentitytestPasskeyUpdateOptions(t, t.Context(), update) }},
		{"/v1/passkey/delete", func() (*http.Response, error) { return IdentitytestPasskeyDeleteOptions(t, t.Context(), remove) }},
	} {
		response, err := call.send()
		if err != nil {
			t.Fatal("fixture request did not reach its verified TLS listener", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 128))
		closeErr := response.Body.Close()
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			response.Request.URL.String() != server.URL+call.path || response.Request.Host != rpHost ||
			string(wire) != "verified fixture transport" || readErr != nil || closeErr != nil {
			t.Fatal("passkey options lost the verified physical route, configured RP or unread response")
		}
	}
}
