package email

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"testing"
)

// Every holder of personal, credential or deployment data prints exactly its
// own fixed marker for every verb and under structured logging, and refuses
// implicit JSON and text export with ErrSensitiveSerialization. The marker is
// the package-qualified type name, so a holder can never borrow another's.
func TestRedactionContractIsExact(t *testing.T) {
	t.Parallel()
	for _, holder := range []any{
		AddressInput(""), Address{}, Cursor(""), AddressGetRequest{}, AddressGetResult{}, AddressListRequest{}, AddressListResult{},
		AdministrativeReadAuditConfig{}, ChangeConfirmRequest{}, ChangeConfirmResult{}, ChangeRecovery{}, ChangeRecoveryRequest{},
		ChangeRecoveryResult{}, ChangeOrigin{}, PreviousAddress{}, registrationVerificationPolicy{}, LifecycleCheckpointCommand{},
		LifecycleCheckpointResult{}, MagicLinkPossessionConfig{}, MagicLinkPossessionSpec{}, MagicLinkPossessionPolicy{},
		ManagedVerificationSpec{}, ManagedVerificationPolicy{}, CapabilityPayload{}, RegistrationVerificationSpec{},
		RegistrationVerificationConfig{}, RegistrationVerificationPolicy{}, AddressRemoveRequest{}, RequestPrimary{},
		VerificationSendRequest{}, ChangeRequestRequest{}, VerificationSendResult{}, ChangeRequestResult{},
		VerificationConfirmRequest{}, VerificationRecovery{}, VerificationConfirmResult{}, VerificationRecoveryRequest{},
		VerificationRecoveryResult{}, VerificationSigninRequest{}, VerificationSigninResult{}, VerificationMFAChallenge{},
	} {
		want := "email." + reflect.TypeOf(holder).Name() + "(redacted)"
		if _, ok := holder.(fmt.Formatter); !ok {
			t.Errorf("%s has no Format", want)
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if got := fmt.Sprintf(verb, holder); got != want {
				t.Errorf("%s printed %q for %s", want, got, verb)
			}
		}
		if valuer, ok := holder.(slog.LogValuer); ok {
			if got := valuer.LogValue(); got.Kind() != slog.KindString || got.String() != want {
				t.Errorf("%s logged %v", want, got)
			}
		}
		if marshaler, ok := holder.(json.Marshaler); ok {
			if data, err := marshaler.MarshalJSON(); data != nil || !errors.Is(err, ErrSensitiveSerialization) {
				t.Errorf("%s exported JSON %q: %v", want, data, err)
			}
		}
		if marshaler, ok := holder.(encoding.TextMarshaler); ok {
			if data, err := marshaler.MarshalText(); data != nil || !errors.Is(err, ErrSensitiveSerialization) {
				t.Errorf("%s exported text %q: %v", want, data, err)
			}
		}
	}
}
