package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSelectPendingUserAnonymizeCascadesRejectsInvalidInputBeforeIO(t *testing.T) {
	bounded, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var invalid identity.InvalidInputError
	for name, call := range map[string]func() error{
		"nil reader": func() error {
			_, err := SelectPendingUserAnonymizeCascades(bounded, nil, UserAnonymizePendingCursor{}, 1)
			return err
		},
		"zero limit": func() error {
			_, err := SelectPendingUserAnonymizeCascades(bounded, &unusablePhoneLifecycleTx{}, UserAnonymizePendingCursor{}, 0)
			return err
		},
		"over limit": func() error {
			_, err := SelectPendingUserAnonymizeCascades(bounded, &unusablePhoneLifecycleTx{}, UserAnonymizePendingCursor{}, 65)
			return err
		},
		"unbounded": func() error {
			_, err := SelectPendingUserAnonymizeCascades(context.Background(), &unusablePhoneLifecycleTx{}, UserAnonymizePendingCursor{}, 1)
			return err
		},
	} {
		if err := call(); !errors.As(err, &invalid) {
			t.Fatal(name, err)
		}
	}
	if _, err := (UserAnonymizePendingIndexMigrationSource{}).Load(context.Background()); !errors.As(err, &invalid) {
		t.Fatal("zero index version accepted", err)
	}
	steps, err := UserAnonymizePendingIndexMigrationSource{Version: 3}.Load(context.Background())
	if err != nil || len(steps) != 1 || steps[0].TransactionMode() != migrations.TransactionModeNone || steps[0].DownSQL() != "" {
		t.Fatal("pending index is not one forward-only concurrent step", err)
	}
}
