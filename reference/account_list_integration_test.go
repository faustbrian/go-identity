//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresLinkedAccountList(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, linkedAccountList: true,
	}, true)
}

func configureReferenceLinkedAccountList(c *reference.StoreConfiguration) {
	query := identity.UserQueryConfig{
		PolicyID: "reference-linked-accounts", PolicyVersion: 9, Clock: clock.System{},
		MaximumDuration: c.SocialOAuth.MaximumDuration, RedactionReasons: []identity.PolicyReason{"linked-account-list"},
		ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
			_, err := identity.ParseIdentifierID(string(id))
			return err
		},
	}
	c.HTTPAccountList = &reference.HTTPAccountListConfiguration{Query: query,
		Redact: func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: query.PolicyID, PolicyVersion: query.PolicyVersion, Reason: "linked-account-list"}, nil
		},
	}
}

func proveReferenceLinkedAccountList(t *testing.T, ctx context.Context, client *http.Client, base string, cookies []*http.Cookie, accounts identity.AccountRepository, user identity.UserID) {
	t.Helper()
	snapshot, err := accounts.ListAccounts(ctx, identity.AccountQuery{TenantID: otpTenant, UserID: user, MaximumAccounts: 100})
	if err != nil || len(snapshot.Accounts) != 1 || snapshot.Accounts[0].Provider != "reference-oidc" {
		t.Fatal("expected one durably linked provider account", err)
	}
	want := snapshot.Accounts[0]
	get := func(signedIn bool) (*http.Response, map[string]json.RawMessage) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/account/list", nil)
		if err != nil {
			t.Fatal(err)
		}
		if signedIn {
			for _, cookie := range cookies {
				r.AddCookie(cookie)
			}
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var body map[string]json.RawMessage
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatalf("account list: status=%d parse=%v", response.StatusCode, err)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("account read was cacheable or issued credentials")
		}
		return response, body
	}
	signedOut, errBody := get(false)
	if signedOut.StatusCode != http.StatusForbidden || len(errBody) != 1 || string(errBody["error"]) != `"denied"` {
		t.Fatalf("signed-out response: status=%d", signedOut.StatusCode)
	}
	resp, body := get(true)
	var rows []map[string]json.RawMessage
	if resp.StatusCode != http.StatusOK || len(body) != 1 || json.Unmarshal(body["accounts"], &rows) != nil || len(rows) != 1 || len(rows[0]) != 3 {
		t.Fatalf("expected the closed one-account projection: status=%d", resp.StatusCode)
	}
	var view struct {
		ID       identity.AccountID `json:"accountID"`
		Provider string             `json:"provider"`
		Version  uint64             `json:"version"`
	}
	wire, err := json.Marshal(rows[0])
	if err != nil || json.Unmarshal(wire, &view) != nil || view.ID != want.ID || view.Provider != want.Provider || view.Version != want.Version {
		t.Fatal("account list did not preserve the linked ID, provider and version")
	}
}
