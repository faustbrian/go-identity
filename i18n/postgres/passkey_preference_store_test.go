package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/i18n"
	"github.com/faustbrian/go-identity/session"
)

func TestPasskeyPreferenceStoreRequiresOwnedComposition(t *testing.T) {
	if factory, err := NewPasskeyPreferenceStoreFactory(nil, PasskeyPreferenceStoreConfig{}); factory != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("missing native dependencies constructed a passkey preference factory", err)
	}
	if store, err := NewPasskeyPreferenceStore(nil, PasskeyPreferenceStoreConfig{}, PreferenceCredentials{}); store != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("missing native dependencies constructed a passkey preference store", err)
	}
}

func TestPasskeyPreferenceStoreConfigRedactsCorrelatedPolicy(t *testing.T) {
	config := PasskeyPreferenceStoreConfig{PolicyID: "sensitive-policy", CurrentNoticeVersion: 934857}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, config)
		if !strings.Contains(rendered, "redacted") || strings.Contains(rendered, "934857") || strings.Contains(rendered, "sensitive-policy") {
			t.Fatal("passkey configuration formatting disclosed correlated policy")
		}
	}
	if _, err := json.Marshal(config); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("passkey preference configuration implicitly serialized as JSON", err)
	}
	if _, err := config.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("passkey preference configuration implicitly serialized as text", err)
	}
}
