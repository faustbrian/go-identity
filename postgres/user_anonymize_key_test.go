package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeKeyRequiresConfiguredOwner(t *testing.T) {
	spec := anonymizationProofIntent()
	_, caller := queryInputs(spec.Binding)
	key, err := identity.NewIdempotencyKey([]byte("anonymization-request"))
	if err != nil {
		t.Fatal(err)
	}
	input := UserAnonymizeKeyRequest{IdempotencyKey: key, UserID: spec.Binding.UserID, Reason: spec.Reason, PolicyID: spec.Binding.PolicyID}
	for _, owner := range []*UserAnonymizeService[struct{}]{nil, {}} {
		command, err := owner.ResolveUserAnonymizeKey(t.Context(), input, caller)
		if err == nil || command != (identity.Command{}) {
			t.Fatal("an absent keyed owner returned original command custody")
		}
	}
}
