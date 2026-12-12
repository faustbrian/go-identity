package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPhoneResetHistoricalInputRetirementRequiresNativeService(t *testing.T) {
	for _, service := range []*PhonePasswordResetRequestService{nil, {},
		{read: func() *phoneResetRequestService { return nil }},
		{read: func() *phoneResetRequestService { return &phoneResetRequestService{} }},
	} {
		got, err := service.StageHistoricalResetRequestInputRetirement(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
		if got != 0 || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("retirement accepted missing native composition", got, err)
		}
	}
}

func TestPhoneResetHistoricalInputRetirementPreservesCancellation(t *testing.T) {
	read := false
	service := &PhonePasswordResetRequestService{read: func() *phoneResetRequestService { read = true; return nil }}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := service.StageHistoricalResetRequestInputRetirement(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
	if got != 0 || !errors.Is(err, context.Canceled) || read {
		t.Fatal("cancelled retirement reached native composition", got, err)
	}
	got, err = service.StageHistoricalResetRequestInputRetirement(nil, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
	if got != 0 || !errors.Is(err, password.ErrPasswordWork) || read {
		t.Fatal("nil-context retirement reached native composition", got, err)
	}
}
