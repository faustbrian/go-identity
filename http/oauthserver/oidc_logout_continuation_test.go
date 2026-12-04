package oauthserverhttp

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestOIDCLogoutContinuationPreservesRequestWithoutTransferringAuthority(t *testing.T) {
	keys, err := keyring.New(map[string][]byte{"logout-fixture": bytes.Repeat([]byte{92}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	service, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	codec := logoutContinuation{secrets: service, key: "logout-fixture", issuer: "https://identity.example.invalid"}
	input := url.Values{"id_token_hint": {"header.payload.signature"}, "client_id": {"relying-party"},
		"post_logout_redirect_uri": {"https://client.example.invalid/signed-out?view=original"}, "state": {"original +/=%?"}}
	now := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)
	sealed, err := codec.seal(t.Context(), "tenant-a", input.Encode(), now)
	if err != nil || sealed == "" {
		t.Fatal("could not carry the original logout request", err)
	}
	for _, value := range []string{input.Get("id_token_hint"), input.Get("post_logout_redirect_uri"), input.Get("state")} {
		if strings.Contains(sealed, value) {
			t.Fatal("continuation disclosed relying-party input")
		}
	}
	restarted := logoutContinuation{secrets: service, key: "logout-fixture", issuer: "https://identity.example.invalid"}
	parameters, err := restarted.open(t.Context(), "tenant-a", sealed, now.Add(time.Second))
	if err != nil || parameters.IDTokenHint != input.Get("id_token_hint") || parameters.ClientID != input.Get("client_id") ||
		parameters.PostLogoutRedirectURI != input.Get("post_logout_redirect_uri") || parameters.State != input.Get("state") {
		t.Fatal("continuation did not retain the exact original parameters", err)
	}
	if _, err := codec.open(t.Context(), "tenant-b", sealed, now.Add(time.Second)); err == nil {
		t.Fatal("different tenant accepted the continuation")
	}
	otherIssuer := codec
	otherIssuer.issuer = "https://other.example.invalid"
	if _, err := otherIssuer.open(t.Context(), "tenant-a", sealed, now.Add(time.Second)); err == nil {
		t.Fatal("different issuer accepted the continuation")
	}
	if _, err := codec.open(t.Context(), "tenant-a", sealed, now.Add(2*time.Minute)); err == nil {
		t.Fatal("earlier continuation read renewed the original input lifetime")
	}
}

func TestOIDCLogoutConfirmationIsAnExplicitLocalForm(t *testing.T) {
	var page bytes.Buffer
	wire := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	synchronizer, err := session.ParseCSRFToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeLogoutConfirmation(&page, "sealed-reference", synchronizer); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`method="post"`, `action="/oauth2/end-session/continue"`, `name="continuation" value="sealed-reference"`, `name="csrf" value="` + wire + `"`, `<button type="submit">`} {
		if !strings.Contains(page.String(), text) {
			t.Fatal("confirmation did not submit the exact local form")
		}
	}
	for _, text := range []string{`<script`, `http-equiv="refresh"`, `id_token_hint`, `post_logout_redirect_uri`} {
		if strings.Contains(page.String(), text) {
			t.Fatal("confirmation added automatic behavior or echoed RP parameters")
		}
	}
}

func TestOIDCLogoutRedirectRetainsTheOriginalStatePresence(t *testing.T) {
	const target = "https://rp.example/logout?view=original"
	for _, tc := range []struct {
		name, query, expected string
	}{
		{"omitted", "", target},
		{"explicit empty", "&state=", target + "&state="},
		{"opaque", "&state=one%2Btwo", target + "&state=one%2Btwo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := "id_token_hint=header.payload.signature&post_logout_redirect_uri=" + url.QueryEscape(target) + tc.query
			parameters, err := parseLogoutContinuationInput(raw)
			if err != nil {
				t.Fatal(err)
			}
			location, err := logoutRedirectLocation(parameters)
			if err != nil || location != tc.expected {
				t.Fatal("logout did not retain the RP's exact state presence and value", err)
			}
		})
	}
}

func TestOIDCLogoutLandingPreservesBrowserOriginAndRPRedirect(t *testing.T) {
	config, _, _, _ := oidcReadFixture(t)
	resolver, err := identityhttp.NewNetworkResolver(config.Network)
	if err != nil {
		t.Fatal(err)
	}
	request := wireRequest("token", "", "")
	facts, err := resolver.Resolve(request)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"logout-fixture": bytes.Repeat([]byte{92}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	service, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)
	codec := logoutContinuation{secrets: service, key: "logout-fixture", issuer: facts.Origin()}
	carried, err := codec.seal(t.Context(), string(facts.TenantID()), "id_token_hint=header.payload.signature", now)
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := session.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	owner := logoutBrowserOwner{continuation: codec, now: func() time.Time { return now }}
	w := httptest.NewRecorder()
	logoutBrowserHeaders(w)
	owner.arrive(w, request, logoutBrowserInput{facts: facts, carried: carried, csrf: synchronizer}, http.MethodGet)
	if w.Code != http.StatusOK || w.Header().Get("Referrer-Policy") != "strict-origin" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("confirmation must retain the real HTTPS Origin without referring the continuation URL")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action https:") || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "base-uri 'none'") {
		t.Fatal("confirmation must allow its native redirect without enabling scripts, frames or a document base")
	}
}
