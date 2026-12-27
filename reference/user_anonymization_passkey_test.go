package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The passkey consumer is opt-in and needs a composed passkey store: absent
// keys select nothing, and keys without a passkey graph are refused.
func TestUserAnonymizationPasskeyRequiresAPasskeyGraph(t *testing.T) {
	native, application, err := composeUserAnonymizationPasskey(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}}, ReferenceDependencies{}, 0)
	if err != nil || native != nil || application != nil {
		t.Fatal("an unselected passkey consumer composed", err)
	}
	selected := StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{Passkey: &UserAnonymizationPasskeyConfig{CurrentKeyVersion: 1}}}
	_, _, err = composeUserAnonymizationPasskey(selected, ReferenceDependencies{}, 0)
	invalid, ok := errors.AsType[identity.InvalidInputError](err)
	if !ok || invalid.Field != "reference_user_anonymization_passkey" {
		t.Fatal("passkey consumer keys composed without a passkey store", err)
	}
	selected.Passkey = &PasskeyConfiguration{}
	_, _, err = composeUserAnonymizationPasskey(selected, ReferenceDependencies{}, 0)
	if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_user_anonymization_passkey" {
		t.Fatal("an invalid passkey consumer configuration was not refused", err)
	}
}
