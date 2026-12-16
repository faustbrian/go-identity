package postgres

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
)

func TestTrustedDevicePreferenceReaderRejectsUnboundState(t *testing.T) {
	if reader, err := NewTrustedDevicePreferenceReader(nil, TrustedDevicePreferenceReaderConfig{}); reader != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("missing native dependencies constructed a trusted-device reader")
	}
	for _, reader := range []*TrustedDevicePreferenceReader{nil, {}} {
		value, err := reader.Read(context.Background(), authentication.BearerCredential{}, i18n.PreferenceKey{TenantID: "tenant", SubjectID: "user"})
		if value != (i18n.Preference{}) || !errors.As(err, new(i18n.PreferenceInputError)) {
			t.Fatal("unbound trusted-device reader returned a preference")
		}
	}
}

func TestTrustedDevicePreferenceReaderRedactsConfiguration(t *testing.T) {
	config := TrustedDevicePreferenceReaderConfig{PolicyVersion: 934857}
	config.Session.Profile.GlobalAuthorityID = "private-device-profile"
	for _, value := range []any{TrustedDevicePreferenceReader{}, config} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if rendered := fmt.Sprintf(verb, value); !strings.Contains(rendered, "redacted") || strings.Contains(rendered, "934857") || strings.Contains(rendered, "private-device-profile") {
				t.Fatal("reader or configuration formatting was not redacted")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("reader or configuration implicitly serialized as JSON")
		}
		if _, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("reader or configuration implicitly serialized as text")
		}
	}
}
