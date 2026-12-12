//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestReferencePostgresProviderInfoHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name    string
		refresh bool
	}{{"metadata only", false}, {"metadata selects refresh version", true}} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, socialProviderRefresh: "rotation", socialProviderRefreshHTTPS: profile.refresh, socialProviderInfoHTTPS: true,
			}, true)
		})
	}
}

func (e referenceProviderRefreshEndpoint) proveProviderInfo(t *testing.T, ctx context.Context, account identity.AccountID, cookies []*http.Cookie, version uint64) uint64 {
	t.Helper()
	if len(cookies) == 0 {
		t.Fatal("expected actual signed-in browser for provider info")
	}
	get := func(original []*http.Cookie) (int, map[string]json.RawMessage) {
		t.Helper()
		target := e.base + "/v1/account/provider-info?" + (url.Values{"accountID": {string(account)}}).Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range original {
			req.AddCookie(cookie)
		}
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if len(resp.Cookies()) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("provider info response was cacheable or issued credentials")
		}
		var result map[string]json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			t.Fatalf("provider info response: status=%d parse=%v", resp.StatusCode, err)
		}
		return resp.StatusCode, result
	}
	if version == 1 {
		status, body := get(nil)
		if status != http.StatusForbidden || len(body) != 1 || string(body["error"]) != `"denied"` {
			t.Fatalf("signed-out request disclosed provider info: status=%d", status)
		}
	}
	status, body := get(cookies)
	var gotVersion uint64
	if status != http.StatusOK || len(body) != 3 || string(body["providerID"]) != `"refresh-fixture"` ||
		string(body["providerSubject"]) != `"42"` || json.Unmarshal(body["tokenVersion"], &gotVersion) != nil || gotVersion != version {
		t.Fatalf("provider info omitted expected metadata or exposed other fields: status=%d version=%d", status, gotVersion)
	}
	if e.externalProviderInfo != nil && (e.infoOnly || version == 2) {
		e.externalProviderInfo(ctx, account, version)
	}
	return gotVersion
}

func selectExternalProviderInfoConsumer(t *testing.T, server *httptest.Server) func(context.Context, identity.AccountID, uint64) {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_PROVIDER_INFO_BINARY")
	if binary == "" {
		return nil
	}
	fixture := makeExternalPasswordSessionFixture(t, server)
	return func(ctx context.Context, account identity.AccountID, version uint64) {
		t.Helper()
		wire := struct {
			externalPasswordSessionFixture
			AccountID    identity.AccountID
			TokenVersion uint64
		}{fixture, account, version}
		runExternalPasswordSessionConsumer(t, ctx, binary, "^TestReferenceAccountProviderInfoLoopback$",
			"IDENTITYTEST_REFERENCE_PROVIDER_INFO_STDIN=1", "identitytest native provider metadata verified", wire)
	}
}
