package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestAPIKeyLegacyAdministrativeRevocationRequiresSelectedReadyGraph(t *testing.T) {
	var owner *APIKeyService
	for _, handle := range []*APIKeyService{owner, {}, {state: &storeState{closed: true}}} {
		if out, err := handle.RevokeLegacyForUser(t.Context(), apikey.AdministrativeRevocation{}); !errors.Is(err, identity.UnavailableError{}) || out.Binding.CommandID != "" {
			t.Fatal("absent/unselected/closed graph exposed imported administrator mutation", err)
		}
	}
}
