package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestExpiredResetPayloadPrivacyRequiresConfiguredCleanerAndBoundedOriginWindow(t *testing.T) {
	var cleaner *UserAnonymizePayloadCleaner
	for _, input := range []struct {
		name  string
		after identity.CommandID
		limit int
	}{
		{name: "unconfigured", limit: 1},
		{name: "empty window", limit: 0},
		{name: "oversized window", limit: 17},
		{name: "invalid origin cursor", after: "not-a-command", limit: 1},
	} {
		t.Run(input.name, func(t *testing.T) {
			result, err := cleaner.EraseExpiredUncertainEmailReset(context.Background(), kernel.UserAnonymizeCascadeScope{}, input.after, input.limit)
			if result != (UserAnonymizeResetPayloadResult{}) || !errors.Is(err, delivery.ErrInvalidInput) {
				t.Fatal("invalid cleanup input acquired a native reset origin window", err)
			}
		})
	}
}
