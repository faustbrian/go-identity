package session

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestPersistedRecordsRedactLogs pins that each stored session record,
// which holds the session lookup and CSRF digests, prints and logs only its
// redacted name. JSON stays its persisted form.
func TestPersistedRecordsRedactLogs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{cacheRecord{}, "session.cacheRecord(redacted)"},
		{cacheSession{}, "session.cacheSession(redacted)"},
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
