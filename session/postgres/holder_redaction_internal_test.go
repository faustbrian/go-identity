package postgres

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

// TestHoldersRedactEveryOutput pins that each holder of key material prints,
// logs and encodes only its redacted name.
func TestHoldersRedactEveryOutput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		value any
		want  string
	}{
		{AdminMFARecoveryIssueExecutor{}, "postgres.AdminMFARecoveryIssueExecutor(redacted)"},
		{AnonymizedSessionCacheCompletion{}, "postgres.AnonymizedSessionCacheCompletion(redacted)"},
		{AnonymizedSessionCompletion{}, "postgres.AnonymizedSessionCompletion(redacted)"},
		{OrganizationDeletionSessionConsumer{}, "postgres.OrganizationDeletionSessionConsumer(redacted)"},
		{PrivacyDownloadIssuer{}, "postgres.PrivacyDownloadIssuer(redacted)"},
		{PrivacyDownloader{}, "postgres.PrivacyDownloader(redacted)"},
		{cookieUpdateProfile{}, "postgres.cookieUpdateProfile(redacted)"},
		{oauthAccountSelectionState{}, "postgres.oauthAccountSelectionState(redacted)"},
		{sessionSnapshotCandidate{}, "postgres.sessionSnapshotCandidate(redacted)"},
		{adminRevokeAllParticipant{}, "postgres.adminRevokeAllParticipant(redacted)"},
		{activeSessionRequest{}, "postgres.activeSessionRequest(redacted)"},
		{mfaRecoveryDispositionRow{}, "postgres.mfaRecoveryDispositionRow(redacted)"},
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
	if !strings.Contains(text.String(), "v="+want) || !strings.Contains(structured.String(), `"v":"`+want+`"`) {
		t.Errorf("slog text %q, json %q, want %q", text.String(), structured.String(), want)
	}
	if out, err := json.Marshal(value); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Errorf("json.Marshal = %q, %v", out, err)
	}
	marshaler, ok := value.(encoding.TextMarshaler)
	if !ok {
		t.Errorf("%T has no MarshalText", value)
		return
	}
	if out, err := marshaler.MarshalText(); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Errorf("MarshalText = %q, %v", out, err)
	}
}
