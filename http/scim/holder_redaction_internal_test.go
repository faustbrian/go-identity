package scimhttp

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
		{managedDeleteConfig{}, "scimhttp.managedDeleteConfig(redacted)"},
		{managedGroupsConditionalConfig{}, "scimhttp.managedGroupsConditionalConfig(redacted)"},
		{managedSearchTransportConfig{}, "scimhttp.managedSearchTransportConfig(redacted)"},
		{managedBrowserInput{}, "scimhttp.managedBrowserInput(redacted)"},
		{managedConnectionDeleteInput{}, "scimhttp.managedConnectionDeleteInput(redacted)"},
		{managedConnectionReconcileInput{}, "scimhttp.managedConnectionReconcileInput(redacted)"},
		{managedCreateInput{}, "scimhttp.managedCreateInput(redacted)"},
		{managedMappingUpdateInput{}, "scimhttp.managedMappingUpdateInput(redacted)"},
		{managedReadInput{}, "scimhttp.managedReadInput(redacted)"},
		{managedRotationInput{}, "scimhttp.managedRotationInput(redacted)"},
		{managedTokenRevokeCookieInput{}, "scimhttp.managedTokenRevokeCookieInput(redacted)"},
		{managedTokenRevokeInput{}, "scimhttp.managedTokenRevokeInput(redacted)"},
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

// TestWireBodiesRedactLogs pins that each wire body or response carrying a
// credential prints and logs only its redacted name; JSON is its purpose.
func TestWireBodiesRedactLogs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{managedDeleteResponse{}, "scimhttp.managedDeleteResponse(redacted)"},
		{managedRotationResponse{}, "scimhttp.managedRotationResponse(redacted)"},
		{managedSearchWireProfile{}, "scimhttp.managedSearchWireProfile(redacted)"},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if got := fmt.Sprintf(verb, tc.value); got != tc.want {
				t.Errorf("Sprintf(%s) = %q, want %q", verb, got, tc.want)
			}
		}
		var structured bytes.Buffer
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", tc.value)
		if !strings.Contains(structured.String(), `"v":"`+tc.want+`"`) {
			t.Errorf("slog json = %q, want %q", structured.String(), tc.want)
		}
	}
}
