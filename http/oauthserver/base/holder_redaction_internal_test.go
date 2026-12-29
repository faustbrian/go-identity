package oauthserverbase

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestWireBodiesRedactLogs pins that each wire body or response carrying a
// credential prints and logs only its redacted name; JSON is its purpose.
func TestWireBodiesRedactLogs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{sessionTokenResponse{}, "oauthserverbase.sessionTokenResponse(redacted)"},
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
