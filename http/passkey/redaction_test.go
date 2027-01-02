package passkeyhttp

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// Every exported state and configuration, and every unexported holder of key
// material, prints only its redacted name and refuses JSON and text export.
func TestPasskeyHTTPValuesRedactAndRefuseExport(t *testing.T) {
	type redacted interface {
		fmt.Formatter
		json.Marshaler
		encoding.TextMarshaler
	}
	for name, value := range map[string]redacted{
		"RegistrationState":       RegistrationState{},
		"SignupState":             SignupState{},
		"SigninState":             SigninState{},
		"UpdateState":             UpdateState{},
		"DeleteState":             DeleteState{},
		"InventoryState":          InventoryState{},
		"SessionUpdateState":      SessionUpdateState{},
		"SessionDeletionState":    SessionDeletionState{},
		"SessionEnrollmentState":  SessionEnrollmentState{},
		"SignupConfig":            SignupConfig{},
		"DeleteConfig":            DeleteConfig{},
		"UpdateConfig":            UpdateConfig{},
		"SigninConfig":            SigninConfig{},
		"RegistrationConfig":      RegistrationConfig{},
		"InventoryConfig":         InventoryConfig{},
		"FeatureConfig":           FeatureConfig{},
		"SessionDeletionConfig":   SessionDeletionConfig{},
		"SessionUpdateConfig":     SessionUpdateConfig{},
		"SessionEnrollmentConfig": SessionEnrollmentConfig{},
		"deleteState":             deleteState{},
		"registrationState":       registrationState{},
		"updateState":             updateState{},
	} {
		want := "passkeyhttp." + name + "(redacted)"
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, value); got != want {
				t.Fatal("a passkey value printed more than its redacted name", name, verb, got)
			}
		}
		if out, err := value.MarshalJSON(); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("a passkey value exported JSON", name, err)
		}
		if out, err := value.MarshalText(); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("a passkey value exported text", name, err)
		}
		if out, err := json.Marshal(value); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("json.Marshal exported a passkey value", name, err)
		}
	}
	for name, holder := range map[string]slog.LogValuer{"deleteState": deleteState{}, "registrationState": registrationState{}, "updateState": updateState{}} {
		if got := holder.LogValue().String(); got != "passkeyhttp."+name+"(redacted)" {
			t.Fatal("a passkey holder logged more than its redacted name", name, got)
		}
	}
}
