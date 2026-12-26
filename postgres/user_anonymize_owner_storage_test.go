package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeOwnerStorageRejectsInvalidInputBeforeIO(t *testing.T) {
	shape := UserAnonymizePhoneStorageShape()
	var invalid identity.InvalidInputError
	if err := RequireUserAnonymizeOwnerStorage(context.Background(), nil, shape); !errors.As(err, &invalid) {
		t.Fatal("nil reader accepted", err)
	}
	if err := RequireUserAnonymizeOwnerStorage(context.Background(), &unusablePhoneLifecycleTx{}, UserAnonymizeOwnerStorageShape{}); !errors.As(err, &invalid) {
		t.Fatal("empty shape accepted", err)
	}
	err := error(UserAnonymizeOwnerStorageError{Consumer: "identity/phone"})
	var storage UserAnonymizeOwnerStorageError
	if !errors.As(err, &storage) || storage.Consumer != "identity/phone" || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("owner storage refusal lost its type or class", err)
	}
	if shape.Consumer != "identity/phone" || len(shape.Tables) != 4 {
		t.Fatal("unexpected phone storage shape")
	}
	for _, table := range shape.Tables {
		if len(slices.Compact(slices.Sorted(slices.Values(table.Columns)))) != len(table.Columns) {
			t.Fatal("duplicate column in", table.Table)
		}
	}
}
