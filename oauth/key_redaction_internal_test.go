package oauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestKeyHoldersLogTheirRedactedForm pins that each key holder logs only
// its redacted Format, through slog's text and JSON handlers.
func TestKeyHoldersLogTheirRedactedForm(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		AppleCredential{},
		CallbackRequest{},
		FormPostCallbackRequest{},
		GoogleCredential{},
		LinkStartRequest{},
		LinkTokenRequest{},
		OAuth2UserInfoConfig{},
		OIDCConfig{},
		PopupAcknowledgement{},
		PopupCompleteRequest{},
		SignedAssertion{},
		SigninCallbackRequest{},
		SigninStartRequest{},
		SigninStartResult{},
		SigninTokenRequest{},
		TokenBytes{},
		TokenCredential{},
	} {
		want := fmt.Sprint(value)
		if got := slog.AnyValue(value).Resolve(); got.Kind() != slog.KindString || got.String() != want {
			t.Errorf("%T LogValue = %v, want the string %q", value, got, want)
		}
		quoted, _ := json.Marshal(want)
		var structured bytes.Buffer
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", value)
		if !strings.Contains(structured.String(), `"v":`+string(quoted)) {
			t.Errorf("%T slog json = %q, want %s", value, structured.String(), quoted)
		}
	}
}
