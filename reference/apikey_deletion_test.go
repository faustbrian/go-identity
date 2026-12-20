package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestAPIKeyDeletionRequiresSelectedReadyGraph(t *testing.T) {
	var handle *APIKeyService
	if out, err := handle.ContributeDeletionKeys(t.Context(), apikey.DeletionKeyCommand{}); !errors.Is(err, identity.UnavailableError{}) || out.Acknowledgement.Valid() {
		t.Fatal("nil graph admitted a key deletion checkpoint", err)
	}
	for _, handle := range []*APIKeyService{{}, {state: &storeState{closed: true}}} {
		if out, err := handle.ContributeDeletionKeys(t.Context(), apikey.DeletionKeyCommand{TenantID: "tenant"}); !errors.Is(err, identity.UnavailableError{}) || out.Acknowledgement.Valid() {
			t.Fatal("unselected/closed graph retained key deletion authority", err)
		}
	}
}
