package postgres

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
)

func TestOTPPreferenceStoreRequiresOwnedComposition(t *testing.T) {
	if factory, err := NewOTPPreferenceStoreFactory(nil, OTPPreferenceStoreConfig{}); factory != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("absent native dependencies constructed an OTP preference factory", err)
	}
	if store, err := NewOTPPreferenceStore(nil, OTPPreferenceStoreConfig{}, PreferenceCredentials{}); store != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("absent native dependencies constructed an OTP preference store", err)
	}
}

func TestOTPPreferenceStoreConfigRedactsCorrelatedPolicy(t *testing.T) {
	config := OTPPreferenceStoreConfig{PolicyID: "sensitive-policy", CurrentNoticeVersion: 934857}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, config)
		if !strings.Contains(rendered, "redacted") || strings.Contains(rendered, "934857") || strings.Contains(rendered, "sensitive-policy") {
			t.Fatal("OTP configuration formatting disclosed correlated policy")
		}
	}
	if _, err := json.Marshal(config); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("OTP preference configuration implicitly serialized as JSON", err)
	}
	if _, err := any(config).(encoding.TextMarshaler).MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("OTP preference configuration implicitly serialized as text", err)
	}
}
