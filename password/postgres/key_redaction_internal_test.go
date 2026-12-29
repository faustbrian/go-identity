package passwordpostgres

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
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
		AdminPasswordSetRequest{},
		DeletionPrimaryRequest{},
		EmailChangeNotificationConfig{},
		EmailManagementConfig{},
		EmailOTPResetConfig{},
		EmailPrimaryRequest{},
		MFAChallengeConfig{},
		MFAEnablePrimaryRequest{},
		OAuthFirstPasswordRequest{},
		PasswordChangeRequest{},
		PhoneChangeConfig{},
		PhonePasswordResetRequestConfig{},
		PhoneRemovalConfig{},
		PhoneVerificationConfig{},
		ReauthenticationConfig{},
		ReauthenticationRequest{},
		SigninConfig{},
		SignupConfig{},
		SignupDeliveryConfig{},
		UserAnonymizePrimaryRequest{},
		UsernameRenameConfig{},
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

// TestKeyHoldersRefuseText pins that each key holder's text encoding
// answers as its JSON encoding does, refusing where that refuses.
func TestKeyHoldersRefuseText(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		PasswordChangeRequest{},
		SignupDeliveryConfig{},
		UsernameRenameConfig{},
	} {
		text, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Errorf("%T has no MarshalText", value)
			continue
		}
		got, gotErr := text.MarshalText()
		want, wantErr := value.(json.Marshaler).MarshalJSON()
		if !bytes.Equal(got, want) || !errors.Is(gotErr, wantErr) {
			t.Errorf("%T MarshalText = %q, %v; MarshalJSON = %q, %v", value, got, gotErr, want, wantErr)
		}
	}
}
