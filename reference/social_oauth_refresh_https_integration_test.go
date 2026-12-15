//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestReferencePostgresProviderRefreshHTTPS(t *testing.T) {
	for _, mode := range []string{"rotation", "rejection", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialProviderRefresh: mode, socialProviderRefreshHTTPS: true,
			}, true)
		})
	}
}

type referenceProviderRefreshEndpoint struct {
	client               *http.Client
	base, origin         string
	providerInfo         bool
	infoOnly             bool
	accessOnly           bool
	accessHTTPS          bool
	externalProviderInfo func(context.Context, identity.AccountID, uint64)
}

type providerRefreshHTTPSReceipt struct {
	CommandID       identity.CommandID `json:"commandID"`
	BeforeVersion   uint64             `json:"beforeVersion"`
	AfterVersion    uint64             `json:"afterVersion"`
	Outcome         string             `json:"outcome"`
	AccessExpiresAt time.Time          `json:"accessExpiresAt"`
}

func (e referenceProviderRefreshEndpoint) prove(t *testing.T, ctx context.Context, fixture *referenceProviderRefreshFixture, account identity.AccountID, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	call := func(version uint64, cookies []*http.Cookie, csrf string) (int, map[string]json.RawMessage) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"accountID": account, "expectedTokenVersion": version})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.base+"/v1/account/refresh-token", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", e.origin)
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if len(resp.Cookies()) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("provider refresh changed cookie custody or returned a cacheable response")
		}
		var result map[string]json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			t.Fatalf("provider refresh response: status=%d parse=%v", resp.StatusCode, err)
		}
		return resp.StatusCode, result
	}
	read := func(version uint64, cookies []*http.Cookie, csrf, outcome string) providerRefreshHTTPSReceipt {
		t.Helper()
		status, body := call(version, cookies, csrf)
		wire, err := json.Marshal(body)
		var out providerRefreshHTTPSReceipt
		wantFields := 4
		if outcome == "refreshed" {
			wantFields++
		}
		if err != nil || json.Unmarshal(wire, &out) != nil || status != http.StatusOK || len(body) != wantFields ||
			out.CommandID == "" || out.BeforeVersion != version || out.AfterVersion != version+1 || out.Outcome != outcome ||
			out.AccessExpiresAt.IsZero() != (outcome == "revoked") {
			t.Fatalf("unexpected provider refresh receipt: status=%d outcome=%q", status, out.Outcome)
		}
		return out
	}
	if status, body := call(1, nil, ""); status != http.StatusForbidden || len(body) != 1 || string(body["error"]) != `"denied"` || fixture.sends.Load() != 0 {
		t.Fatalf("signed-out request had an observable refresh effect: status=%d provider calls=%d", status, fixture.sends.Load())
	}
	cookies, csrf := fresh()
	initialVersion := uint64(1)
	if e.providerInfo {
		initialVersion = e.proveProviderInfo(t, ctx, account, cookies, initialVersion)
	}
	if fixture.mode == "ambiguous" {
		status, body := call(1, cookies, csrf)
		var original identity.CommandID
		if status != http.StatusServiceUnavailable || len(body) != 2 || string(body["error"]) != `"unknown"` ||
			json.Unmarshal(body["commandID"], &original) != nil || original == "" {
			t.Fatalf("uncertain provider response did not preserve the original command: status=%d", status)
		}
		// Unfinished native work remains scoped to the original browser
		// session; a later session can recover only committed receipts.
		status, body = call(1, cookies, csrf)
		var repeated identity.CommandID
		if status != http.StatusServiceUnavailable || len(body) != 2 || string(body["error"]) != `"unknown"` ||
			json.Unmarshal(body["commandID"], &repeated) != nil || repeated != original || fixture.sends.Load() != 1 {
			t.Fatalf("uncertain retry changed command or re-exchanged: status=%d sends=%d", status, fixture.sends.Load())
		}
		return
	}
	outcome := "refreshed"
	if fixture.mode == "rejection" {
		outcome = "revoked"
	}
	original := read(initialVersion, cookies, csrf, outcome)
	cookies, csrf = fresh()
	if retry := read(initialVersion, cookies, csrf, outcome); retry != original || fixture.sends.Load() != 1 {
		t.Fatalf("original receipt was lost or provider was called again: sends=%d", fixture.sends.Load())
	}
	if outcome == "revoked" {
		if status, body := call(2, cookies, csrf); status != http.StatusServiceUnavailable || len(body) != 1 || string(body["error"]) != `"unavailable"` || fixture.sends.Load() != 1 {
			t.Fatalf("retired grant was reused: status=%d sends=%d", status, fixture.sends.Load())
		}
		return
	}
	nextVersion := original.AfterVersion
	if e.providerInfo {
		nextVersion = e.proveProviderInfo(t, ctx, account, cookies, nextVersion)
	}
	next := read(nextVersion, cookies, csrf, outcome)
	if next.CommandID == original.CommandID || fixture.sends.Load() != 2 {
		t.Fatal("next version did not use the rotated provider grant")
	}
	if e.providerInfo {
		e.proveProviderInfo(t, ctx, account, cookies, next.AfterVersion)
		if fixture.sends.Load() != 2 {
			t.Fatal("metadata read called the provider instead of the native snapshot")
		}
	}
}
