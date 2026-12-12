package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPhoneResetModernInputCleanupRequiresSelectedNativeService(t *testing.T) {
	for _, service := range []*PhonePasswordResetRequestService{nil, {},
		{read: func() *phoneResetRequestService { return nil }},
		{read: func() *phoneResetRequestService { return &phoneResetRequestService{} }},
	} {
		page, err := service.ObserveModernResetRequestInputs(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "", 1)
		if page.Held || page.More || page.NextAfter != "" || len(page.Originals) != 0 || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("selection accepted missing or unselected native composition", err)
		}
		got, err := service.StageModernResetRequestInputRetirement(t.Context(), nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
		if got != 0 || !errors.Is(err, password.ErrPasswordWork) {
			t.Fatal("retirement accepted missing or unselected native composition", got, err)
		}
	}
}

func TestPhoneResetModernInputCleanupPreservesCancellation(t *testing.T) {
	read := false
	service := &PhonePasswordResetRequestService{read: func() *phoneResetRequestService { read = true; return nil }}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	page, err := service.ObserveModernResetRequestInputs(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "", 1)
	if page.Held || page.More || len(page.Originals) != 0 || !errors.Is(err, context.Canceled) || read {
		t.Fatal("cancelled selection reached native composition", err)
	}
	got, err := service.StageModernResetRequestInputRetirement(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
	if got != 0 || !errors.Is(err, context.Canceled) || read {
		t.Fatal("cancelled retirement reached native composition", got, err)
	}
	_, err = service.ObserveModernResetRequestInputs(nil, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "", 1)
	if !errors.Is(err, password.ErrPasswordWork) || read {
		t.Fatal("nil-context selection reached native composition", err)
	}
	got, err = service.StageModernResetRequestInputRetirement(nil, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizePhoneResetRequestInputSelection{}, "")
	if got != 0 || !errors.Is(err, password.ErrPasswordWork) || read {
		t.Fatal("nil-context retirement reached native composition", got, err)
	}
}
