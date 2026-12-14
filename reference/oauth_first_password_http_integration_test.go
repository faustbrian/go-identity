//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
)

// The separate graph fixture supplies original/sibling browser captures and its
// committed native proof. This helper neither produces proof nor reconstructs
// cookies; only the selected real HTTPS adapter can invoke password creation.
func proveReferenceOAuthFirstPasswordHTTPS(t *testing.T, ctx context.Context, client *http.Client, endpoint, origin string, selected bool, original, sibling referenceOAuthFirstPasswordSource, originalCookie, siblingCookie *http.Cookie, proofID auth.ProofID, candidate, idempotencyKey string) password.OAuthFirstPasswordResult {
	t.Helper()
	if !selected {
		response, _ := invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, originalCookie, "", proofID, candidate, idempotencyKey)
		if response.StatusCode != http.StatusNotFound {
			t.Fatal("unselected OAuth first-password HTTPS operation was reachable", response.StatusCode)
		}
		return password.OAuthFirstPasswordResult{}
	}
	if originalCookie == nil || siblingCookie == nil || proofID == "" {
		t.Fatal("OAuth first-password HTTPS witness requires the original real cookie captures and proof")
	}
	originalSession, originalErr := original.session.Bindings()
	siblingSession, siblingErr := sibling.session.Bindings()
	if originalErr != nil || siblingErr != nil || originalSession.UserID != siblingSession.UserID || originalSession.SessionID == siblingSession.SessionID {
		t.Fatal("OAuth first-password HTTPS denial requires distinct genuine same-user sessions")
	}
	originalCSRF, err := original.csrf.Reveal()
	if err != nil {
		t.Fatal("original browser synchronizer unavailable")
	}
	siblingCSRF, err := sibling.csrf.Reveal()
	if err != nil {
		t.Fatal("sibling browser synchronizer unavailable")
	}
	const siblingKey = "reference-http-oauth-first-password-sibling-denial"
	if idempotencyKey == "" || idempotencyKey == siblingKey {
		t.Fatal("original HTTPS request needs its own distinct unchanged key")
	}
	response, denied := invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, "https://other.example.invalid", originalCookie, originalCSRF, proofID, candidate, idempotencyKey)
	if response.StatusCode != http.StatusForbidden || denied != (passwordhttp.FirstPasswordResponse{Error: "identity.http.origin_denied"}) {
		t.Fatal("cross-origin HTTPS request reached the selected password owner", response.StatusCode)
	}
	response, denied = invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, originalCookie, "", proofID, candidate, idempotencyKey)
	if response.StatusCode != http.StatusForbidden || denied != (passwordhttp.FirstPasswordResponse{CommitOutcome: "none", Error: "origin_or_csrf_denied"}) {
		t.Fatal("original HTTPS submission did not require its synchronizer", response.StatusCode)
	}
	response, denied = invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, siblingCookie, siblingCSRF, proofID, candidate, siblingKey)
	if response.StatusCode != http.StatusForbidden || denied.Set || denied.CommandID != "" || denied.CredentialVersion != 0 || denied.CommitOutcome != "none" || denied.Error != "denied" {
		t.Fatal("sibling browser did not receive the selected operation's denial", response.StatusCode, denied.CommitOutcome)
	}
	response, committed := invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, originalCookie, originalCSRF, proofID, candidate, idempotencyKey)
	if response.StatusCode != http.StatusOK || !committed.Set || committed.CommitOutcome != "committed" || committed.CredentialVersion != 1 || committed.Error != "" {
		t.Fatal("original OAuth HTTPS submission did not commit initial password material", response.StatusCode, committed.CommitOutcome)
	}
	command, err := identity.ParseCommandID(string(committed.CommandID))
	if err != nil {
		t.Fatal("OAuth HTTPS response omitted the original native command")
	}
	response, repeated := invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, originalCookie, originalCSRF, proofID, candidate, idempotencyKey)
	if response.StatusCode != http.StatusOK || repeated != committed {
		t.Fatal("exact OAuth HTTPS retry changed its original committed metadata", response.StatusCode, repeated.CommitOutcome)
	}
	return password.OAuthFirstPasswordResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, CredentialVersion: committed.CredentialVersion}
}

func invokeReferenceOAuthFirstPasswordHTTPS(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, cookie *http.Cookie, csrf string, proofID auth.ProofID, candidate, idempotencyKey string) (*http.Response, passwordhttp.FirstPasswordResponse) {
	t.Helper()
	wire, err := json.Marshal(map[string]string{"proofID": string(proofID), "newPassword": candidate})
	if err != nil {
		t.Fatal("cannot serialize original OAuth first-password submission")
	}
	defer clear(wire)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/password/set", bytes.NewReader(wire))
	if err != nil {
		t.Fatal("cannot construct OAuth first-password HTTPS request")
	}
	// Retain the supplied verified TLS transport, but never let an ambient jar,
	// redirect or automatic body replay replace this exact original invocation.
	client := *base
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	request.Header.Set("Idempotency-Key", idempotencyKey)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("OAuth first-password HTTPS request failed")
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(payload) > 16384 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("OAuth first-password response lost bounded verified TLS or changed browser custody")
	}
	if response.StatusCode != http.StatusNotFound && response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("selected OAuth first-password response permits caching")
	}
	secrets := []string{csrf, candidate, string(proofID)}
	if cookie != nil {
		secrets = append(secrets, cookie.Value)
	}
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(payload, []byte(secret)) {
			t.Fatal("OAuth first-password response disclosed original secret custody")
		}
	}
	var result passwordhttp.FirstPasswordResponse
	// Reference's global CORS guard rejects a foreign origin before operation
	// dispatch; it cannot report any native command or outcome.
	if response.StatusCode == http.StatusForbidden && bytes.Equal(payload, []byte("identity.http.origin_denied\n")) {
		result.Error = "identity.http.origin_denied"
	} else if response.StatusCode != http.StatusNotFound {
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("OAuth first-password response was not bounded native metadata", response.StatusCode)
		}
	}
	return response, result
}
