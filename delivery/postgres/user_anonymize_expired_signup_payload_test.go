package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeExpiredSignupPayloadRequiresConfiguredCleaner(t *testing.T) {
	var cleaner *UserAnonymizePayloadCleaner
	result, err := cleaner.EraseExpiredUncertainSignup(context.Background(), kernel.UserAnonymizeCascadeScope{})
	if result != (UserAnonymizeExpiredPayloadResult{}) || !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("unconfigured cleaner acquired original signup payload custody", err)
	}
}
