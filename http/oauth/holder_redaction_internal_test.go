package oauthhttp

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// TestHoldersRedactEveryOutput pins that each holder of key material prints,
// logs and encodes only its redacted name.
func TestHoldersRedactEveryOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{oneTapCallbackState{}, "oauthhttp.oneTapCallbackState(redacted)"},
		{oneTapRedirectCallbackState{}, "oauthhttp.oneTapRedirectCallbackState(redacted)"},
		{accountUnlinkState{}, "oauthhttp.accountUnlinkState(redacted)"},
		{logoutStartState{}, "oauthhttp.logoutStartState(redacted)"},
		{oneTapCallbackDelivery{}, "oauthhttp.oneTapCallbackDelivery(redacted)"},
		{providerAccessTokenState{}, "oauthhttp.providerAccessTokenState(redacted)"},
		{providerInfoState{}, "oauthhttp.providerInfoState(redacted)"},
		{providerRefreshState{}, "oauthhttp.providerRefreshState(redacted)"},
		{requestState{}, "oauthhttp.requestState(redacted)"},
		{signinStartState{}, "oauthhttp.signinStartState(redacted)"},
		{formPostLinkCallbackState{}, "oauthhttp.formPostLinkCallbackState(redacted)"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			assertHolderRedacted(t, tc.value, tc.want)
		})
	}
}

func assertHolderRedacted(t *testing.T, value any, want string) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		if got := fmt.Sprintf(verb, value); got != want {
			t.Errorf("Sprintf(%s) = %q, want %q", verb, got, want)
		}
	}
	var text, structured bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("m", "v", value)
	slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", value)
	if !strings.Contains(text.String(), "v="+want) && !strings.Contains(text.String(), "v="+fmt.Sprintf("%q", want)) || !strings.Contains(structured.String(), `"v":"`+want+`"`) {
		t.Errorf("slog text %q, json %q, want %q", text.String(), structured.String(), want)
	}
	if out, err := json.Marshal(value); out != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Errorf("json.Marshal = %q, %v", out, err)
	}
	marshaler, ok := value.(encoding.TextMarshaler)
	if !ok {
		t.Errorf("%T has no MarshalText", value)
		return
	}
	if out, err := marshaler.MarshalText(); out != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Errorf("MarshalText = %q, %v", out, err)
	}
}
