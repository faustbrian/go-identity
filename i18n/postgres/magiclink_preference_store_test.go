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

func TestMagicLinkPreferenceStoreRequiresOwnedComposition(t *testing.T) {
	if factory, err := NewMagicLinkPreferenceStoreFactory(nil, MagicLinkPreferenceStoreConfig{}); factory != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("absent native dependencies constructed a magic-link preference factory", err)
	}
	if store, err := NewMagicLinkPreferenceStore(nil, MagicLinkPreferenceStoreConfig{}, PreferenceCredentials{}); store != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("absent native dependencies constructed a magic-link preference store", err)
	}
}

func TestMagicLinkPreferenceStoreConfigRedactsCorrelatedPolicy(t *testing.T) {
	config := MagicLinkPreferenceStoreConfig{PolicyID: "sensitive-policy", CurrentNoticeVersion: 934857}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, config)
		if !strings.Contains(rendered, "redacted") || strings.Contains(rendered, "934857") || strings.Contains(rendered, "sensitive-policy") {
			t.Fatal("magic-link configuration formatting disclosed correlated policy")
		}
	}
	if _, err := json.Marshal(config); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("magic-link preference configuration implicitly serialized as JSON", err)
	}
	if _, err := any(config).(encoding.TextMarshaler).MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("magic-link preference configuration implicitly serialized as text", err)
	}
}
