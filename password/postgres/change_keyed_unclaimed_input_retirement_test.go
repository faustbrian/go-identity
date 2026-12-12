package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUnclaimedPasswordChangeInputRetirementRequiresNativeService(t *testing.T) {
	for _, service := range []*KeyedPasswordChangeService{nil, {},
		{native: &PasswordChangeService{}},
		{native: &PasswordChangeService{source: &ReauthenticationService{}}},
	} {
		got, err := service.StageUnclaimedPasswordChangeInputRetirement(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "")
		if got != 0 || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("retirement accepted missing native composition", err)
		}
	}
}

func TestUnclaimedPasswordChangeInputRetirementPreservesCancellation(t *testing.T) {
	service := &KeyedPasswordChangeService{config: func() KeyedPasswordChangeConfig {
		t.Fatal("cancelled retirement read native configuration")
		return KeyedPasswordChangeConfig{}
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := service.StageUnclaimedPasswordChangeInputRetirement(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "")
	if got != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled retirement lost context failure", err)
	}
	got, err = service.StageUnclaimedPasswordChangeInputRetirement(nil, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "")
	if got != 0 || !errors.Is(err, password.ErrPasswordWork) {
		t.Fatal("nil-context retirement reached native composition", err)
	}
}
