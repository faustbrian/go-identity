//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
)

func TestReferencePostgresSocialUnlinkHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
		linkedAccountList: true, socialOIDCUnlinkHTTPS: true,
	}, true)
}

func proveReferenceSocialUnlinkHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string,
	fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool, deferred ...func(),
) {
	t.Helper()
	call := func(method, path, key, csrf string, cookies []*http.Cookie, body, result any) int {
		t.Helper()
		var wire []byte
		if body != nil {
			var err error
			wire, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s issued a cookie or omitted no-store", path)
		}
		if result != nil {
			if err := json.NewDecoder(response.Body).Decode(result); err != nil {
				t.Fatalf("%s: could not read response (%d): %v", path, response.StatusCode, err)
			}
		}
		return response.StatusCode
	}
	list := func(cookies []*http.Cookie) []struct {
		ID      identity.AccountID `json:"accountID"`
		Version uint64             `json:"version"`
	} {
		t.Helper()
		var result struct {
			Accounts []struct {
				ID      identity.AccountID `json:"accountID"`
				Version uint64             `json:"version"`
			} `json:"accounts"`
		}
		if status := call(http.MethodGet, "/v1/account/list", "", "", cookies, nil, &result); status != http.StatusOK {
			t.Fatalf("could not read linked accounts: status=%d", status)
		}
		return result.Accounts
	}
	original, csrf := fresh()
	accounts := list(original)
	if len(accounts) != 1 || accounts[0].ID == "" || accounts[0].Version == 0 {
		t.Fatal("expected the actual linked account and its version")
	}
	var verified passwordhttp.VerificationResponse
	verification := map[string]string{
		"password": "synthetic-registration-password", "purpose": "identity.password.verify",
		"action": "identity.account.unlink", "audience": nativeUnlinkAudience,
	}
	if status := call(http.MethodPost, "/v1/password/verify", "", csrf, original, verification, &verified); status != http.StatusOK || !verified.Verified || verified.Proof == nil {
		t.Fatalf("password proof unavailable: status=%d", status)
	}
	revoke := len(deferred) == 1
	wantProvider := `"not_requested"`
	if revoke {
		wantProvider = `"pending"`
	}
	body := map[string]any{"accountID": accounts[0].ID, "expectedVersion": accounts[0].Version, "revokeProvider": revoke, "proofID": verified.Proof.ProofID}
	const key = "reference-social-unlink-key"
	const path = "/v1/account/unlink"
	var first, recovered map[string]json.RawMessage
	if status := call(http.MethodPost, path, key, csrf, original, body, &first); status != http.StatusOK ||
		string(first["localOutcome"]) != `"unlinked"` || string(first["providerOutcome"]) != wantProvider || len(first["version"]) == 0 {
		t.Fatalf("local unlink did not return its committed receipt: status=%d", status)
	}
	if readSession(original) {
		t.Fatal("unlink left the initiating session active")
	}
	if status := call(http.MethodPost, path, key, csrf, original, body, nil); status != http.StatusUnauthorized && status != http.StatusForbidden {
		t.Fatalf("revoked session could still access unlink: status=%d", status)
	}
	current, currentCSRF := fresh()
	if !readSession(current) || len(list(current)) != 0 {
		t.Fatal("unlink did not preserve password sign-in or remove the linked account")
	}
	status := call(http.MethodPost, path, key, currentCSRF, current, body, &recovered)
	before, _ := json.Marshal(first)
	after, _ := json.Marshal(recovered)
	if status != http.StatusOK || !bytes.Equal(before, after) || !readSession(current) {
		t.Fatalf("original receipt was not recovered without repeating unlink: status=%d", status)
	}
	if revoke {
		deferred[0]()
	}
}
