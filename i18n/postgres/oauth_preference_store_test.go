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

func TestOAuthPreferenceStoreRequiresOwnedComposition(t *testing.T) {
	if factory, err := NewOAuthPreferenceStoreFactory(nil, OAuthPreferenceStoreConfig{}); factory != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("absent native dependencies constructed a OAuth preference factory", err)
	}
	if store, err := NewOAuthPreferenceStore(nil, OAuthPreferenceStoreConfig{}, PreferenceCredentials{}); store != nil || !errors.As(err, new(i18n.PreferenceInputError)) {
		t.Fatal("absent native dependencies constructed a OAuth preference store", err)
	}
}

func TestOAuthPreferenceStoreConfigRedactsCorrelatedPolicy(t *testing.T) {
	config := OAuthPreferenceStoreConfig{PolicyID: "sensitive-policy", CurrentNoticeVersion: 934857}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		rendered := fmt.Sprintf(verb, config)
		if !strings.Contains(rendered, "redacted") || strings.Contains(rendered, "934857") || strings.Contains(rendered, "sensitive-policy") {
			t.Fatal("OAuth configuration formatting disclosed correlated policy")
		}
	}
	if _, err := json.Marshal(config); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("OAuth preference configuration implicitly serialized as JSON", err)
	}
	if _, err := any(config).(encoding.TextMarshaler).MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("OAuth preference configuration implicitly serialized as text", err)
	}
}
