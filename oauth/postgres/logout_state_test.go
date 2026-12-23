package postgres

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestParseLogoutCallbackAcceptsOnlyTheRPLogoutShape(t *testing.T) {
	state := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	for query, want := range map[string]string{
		"state=" + state:                                   logoutCompleteKind,
		"state=" + state + "&error=server_error":           logoutErrorKind,
		"error=x&error_description=y&state=" + state:       logoutErrorKind,
		"error_uri=https%3A%2F%2Fx&error=a&state=" + state: logoutErrorKind,
	} {
		got, kind, err := parseLogoutCallback(query)
		if err != nil || got != state || kind != want {
			t.Fatalf("%q: kind=%q err=%v", query, kind, err)
		}
	}
	for _, query := range []string{
		"", "state=short", "state=" + state + "&state=" + state, "state=" + state + "&code=x",
		"state=" + state + "&error_description=y", "state=" + state + "=", "error=x", strings.Repeat("a", logoutRawQueryLimit+1),
	} {
		if _, _, err := parseLogoutCallback(query); err == nil {
			t.Fatalf("%q accepted", query)
		}
	}
}

func TestLogoutStateDigestIsKeyedAndDomainSeparated(t *testing.T) {
	state := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	key := [32]byte{7}
	a := logoutStateDigest("tenant-a", key, state)
	if a == ([32]byte{}) || a == logoutStateDigest("tenant-b", key, state) || a == logoutStateDigest("tenant-a", [32]byte{8}, state) {
		t.Fatal("digest is not bound to tenant and key")
	}
	if logoutStateDigest("tenant-a", [32]byte{}, state) != ([32]byte{}) || logoutStateDigest("tenant-a", key, "short") != ([32]byte{}) {
		t.Fatal("zero key or non-canonical state produced a digest")
	}
}

func TestLogoutMigrationSourceRefusesInvalidSelection(t *testing.T) {
	ctx := context.Background()
	for _, source := range []LogoutMigrationSource{{Schema: "", Version: 1}, {Schema: "identity", Version: 1}, {Schema: "oauth_rp", Version: 0}, {Schema: "Bad", Version: 1}} {
		if _, err := source.Load(ctx); err == nil {
			t.Fatalf("%+v loaded", source)
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := (LogoutMigrationSource{Schema: "oauth_rp", Version: 1}).Load(nil); err == nil {
		t.Fatal("nil context loaded")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := (LogoutMigrationSource{Schema: "oauth_rp", Version: 1}).Load(cancelled); err != context.Canceled {
		t.Fatal("cancellation", err)
	}
	history, err := (LogoutMigrationSource{Schema: "oauth_rp", Version: 9}).Load(ctx)
	if err != nil || len(history) != 1 || history[0].Version() != migrations.Version(9) || !strings.Contains(history[0].UpSQL(), `"oauth_rp".logout_transactions`) {
		t.Fatal("history", err)
	}
}
