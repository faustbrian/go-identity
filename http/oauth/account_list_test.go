package oauthhttp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestLinkedAccountListCompletePageFitsTransport(t *testing.T) {
	result := identity.AccountListResult{Accounts: make([]identity.Account, 100)}
	for i := range result.Accounts {
		// Imported account IDs retain their bytes. Ampersands in identifiers
		// expand in the standard JSON encoder even without any provider data.
		id := identity.AccountID(fmt.Sprintf("%03d-%s", i, strings.Repeat("&", 124)))
		result.Accounts[i] = identity.Account{ID: id, TenantID: "tenant-a", UserID: "user-a", Provider: "oidc", Version: 1}
	}
	rows, err := projectAccountList(result, "tenant-a", "user-a")
	if err != nil || len(rows) != len(result.Accounts) {
		t.Fatal("valid complete account list was not projected", err)
	}
	body, err := json.Marshal(struct {
		Accounts []accountListRow `json:"accounts"`
	}{rows})
	if err != nil || len(body) > accountListMaxBytes {
		t.Fatalf("complete account list exceeds response budget: %d bytes, cap %d", len(body), accountListMaxBytes)
	}
}
