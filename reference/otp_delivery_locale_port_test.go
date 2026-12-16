package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
)

type referenceOTPLocaleSender interface {
	SendWithLocales(context.Context, otp.SendRequest, []string) (otp.SendResult, error)
}

func TestReferenceOTPHandlePreservesNativeLocalePort(t *testing.T) {
	t.Parallel()
	state := &storeState{
		lifetime: context.Background(),
		tenants:  map[string]*tenantRecovery{"selected": {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, otp: new(otppg.SendService)},
	}
	service, err := (FeatureSet{state: state}).OTP()
	if err != nil {
		t.Fatal(err)
	}
	localized, ok := service.(referenceOTPLocaleSender)
	if !ok {
		t.Fatal("FeatureSet.OTP erased the native per-request locale port")
	}

	// An invalid native owner is sufficient to observe native denial without
	// database IO. Successful rendering and replay need the native graph fixture.
	result, err := localized.SendWithLocales(t.Context(), otp.SendRequest{TenantID: "selected"}, []string{"fi", "en"})
	if !errors.Is(err, otppg.ErrInvalidCommand) || result != (otp.SendResult{}) {
		t.Fatal("locale port changed the native denial or disclosed identifying state", err)
	}
	if state.active != 0 {
		t.Fatal("native denial leaked graph admission")
	}

	state.closed = true
	result, err = localized.SendWithLocales(t.Context(), otp.SendRequest{TenantID: "selected"}, []string{"fi"})
	if !errors.As(err, new(identity.UnavailableError)) || result != (otp.SendResult{}) {
		t.Fatal("retained locale handle escaped graph closure", err)
	}
}

func TestReferenceOTPLocalePortRejectsMissingGraphAndTenant(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		state *storeState
	}{
		{name: "zero handle"},
		{name: "missing features", state: &storeState{}},
		{name: "uncomposed", state: &storeState{features: &featureState{}}},
		{name: "not initialized", state: &storeState{features: &featureState{composed: true, otp: new(otppg.SendService)}}},
		{name: "closed", state: &storeState{closed: true, features: &featureState{composed: true, ready: true, otp: new(otppg.SendService)}}},
		{name: "unselected OTP", state: &storeState{
			lifetime: context.Background(), tenants: map[string]*tenantRecovery{"selected": {}},
			features: &featureState{composed: true, ready: true, timeout: time.Second},
		}},
		{name: "unselected tenant", state: &storeState{
			lifetime: context.Background(),
			features: &featureState{composed: true, ready: true, timeout: time.Second, otp: new(otppg.SendService)},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			localized, ok := any(composedOTP{state: test.state}).(referenceOTPLocaleSender)
			if !ok {
				t.Fatal("composed OTP lacks native locale port")
			}
			result, err := localized.SendWithLocales(t.Context(), otp.SendRequest{TenantID: "selected"}, []string{"fi"})
			if result != (otp.SendResult{}) {
				t.Fatal("denied locale request disclosed identifying state")
			}
			if test.state == nil {
				if !errors.As(err, new(identity.InvalidInputError)) {
					t.Fatal("zero handle did not deny invalid feature entry", err)
				}
			} else if !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("unavailable graph or tenant reached the native owner", err)
			}
			if test.state != nil && test.state.active != 0 {
				t.Fatal("denied request leaked graph admission")
			}
		})
	}
}

func TestReferenceOTPLocalePortPreservesCallerCancellation(t *testing.T) {
	t.Parallel()
	state := &storeState{
		lifetime: context.Background(), tenants: map[string]*tenantRecovery{"selected": {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, otp: new(otppg.SendService)},
	}
	localized, ok := any(composedOTP{state: state}).(referenceOTPLocaleSender)
	if !ok {
		t.Fatal("composed OTP lacks native locale port")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err := localized.SendWithLocales(ctx, otp.SendRequest{TenantID: "selected"}, []string{"fi"})
	if !errors.Is(err, context.Canceled) || result != (otp.SendResult{}) || state.active != 0 {
		t.Fatal("canceled caller reached native work or retained admission", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	result, err = localized.SendWithLocales(nil, otp.SendRequest{TenantID: "selected"}, nil)
	if !errors.As(err, new(identity.InvalidInputError)) || result != (otp.SendResult{}) || state.active != 0 {
		t.Fatal("nil caller reached native work or retained admission", err)
	}
}
