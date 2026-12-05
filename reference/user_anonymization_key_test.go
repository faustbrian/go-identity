package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestAdminUserAnonymizeKeyRequestRequiresSelectedGraphAndRedacts(t *testing.T) {
	input := AdminUserAnonymizeKeyRequest{TargetID: "example-target"}
	if got := fmt.Sprintf("%+v", input); got != "reference.AdminUserAnonymizeKeyRequest(redacted)" {
		t.Fatal("anonymization request exposed private input in diagnostics")
	}
	if payload, err := json.Marshal(input); !errors.Is(err, session.ErrSecretSerialization) || payload != nil {
		t.Fatal("anonymization request permitted implicit export", err)
	}
	result, err := (*UserAnonymizationService)(nil).RequestKeyed(t.Context(), input, AdminUserAnonymizeSession{})
	if err == nil || result != (identity.CommandResult{}) {
		t.Fatal("unselected graph returned a command outcome")
	}
}
