package password_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func TestKeyedAdminPasswordSetCarrierRetainsNoAuthorityAndRedacts(t *testing.T) {
	r := password.KeyedAdminPasswordSetRequest{Reason: "private administrative reason", ForceChange: false}
	if strings.Contains(fmt.Sprintf("%#v", r), r.Reason) {
		t.Fatal("whole request diagnostics exposed reason/custody")
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("admin password carrier serialized")
	}
	var result password.AdminPasswordSetResult
	if result.CredentialVersion != 0 || result.SessionRevocation != (session.RevocationResult{}) {
		t.Fatal("zero result fabricated commitment")
	}
}
