package sessionhttp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// wireSecurity returns the operation's exact security array and its
// description.
func wireSecurity(t *testing.T, w []byte) (string, string) {
	t.Helper()
	var definition struct {
		Description string          `json:"description"`
		Security    json.RawMessage `json:"security"`
	}
	if err := json.Unmarshal(w, &definition); err != nil {
		t.Fatal(err)
	}
	return string(definition.Security), definition.Description
}

// A selected transfer target and account set each declare their own
// security scheme on GET, with the account set kept after the guest branch
// replaces the ordinary list; logout documents only the selected slot.
func TestSessionWireDocumentsTransferAndAccountSetSelections(t *testing.T) {
	c := SignOutConfig{GetConfig: GetConfig{Transport: session.CredentialCookie, Transferred: &TransferredGetSelection{}, AccountSet: &GetAccountSetSelection{}, Anonymous: &AnonymousGetConfig{}}}
	read := sessionWire(c, false)
	var schemes []string
	for _, scheme := range read.SecuritySchemes {
		schemes = append(schemes, scheme.Name)
	}
	if !slices.Equal(schemes, []string{"SessionCookie", "AnonymousSessionCookie", "TransferredSessionBearer", "SelectedAccountSetContainerCookie"}) {
		t.Fatal("GET declared the wrong security schemes", schemes)
	}
	// Each entry is an alternative: the unauthenticated read ({}), the
	// permanent cookie, the guest cookie, the transferred bearer and the
	// selected account-set container.
	security, description := wireSecurity(t, read.Definition)
	if want := `[{},{"SessionCookie":[]},{"AnonymousSessionCookie":[]},{"TransferredSessionBearer":[]},{"SelectedAccountSetContainerCookie":[]}]`; security != want {
		t.Fatal("GET security alternatives changed", security)
	}
	if !strings.Contains(description, "only a transferred bearer may authenticate") || !strings.Contains(description, "a sealed container fixes the single original cookie slot") {
		t.Fatal("GET description omits a selection", description)
	}
	if !strings.Contains(string(read.Definition), `"principal"`) || strings.Count(string(read.Definition), `"const":true`) < 2 {
		t.Fatal("GET omits the transferred authenticated read shape")
	}
	logout := sessionWire(c, true)
	if len(logout.SecuritySchemes) != 0 {
		t.Fatal("signout redeclared shared schemes", logout.SecuritySchemes)
	}
	security, description = wireSecurity(t, logout.Definition)
	if want := `[{},{"SessionCookie":[]},{"SelectedAccountSetContainerCookie":[]}]`; security != want || strings.Contains(description, "transferred bearer") {
		t.Fatal("signout security alternatives or description changed", security, description)
	}
	if !strings.Contains(string(logout.Definition), "Confirmed selected-account logout clears only the selected host-only slot") {
		t.Fatal("signout omits the selected-slot deletion")
	}
}
