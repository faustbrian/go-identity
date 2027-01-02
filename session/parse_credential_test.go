package session_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func TestParseCredentialHasOneRefusalPath(t *testing.T) {
	wire := strings.Repeat("A", 43)
	for _, kind := range []session.CredentialKind{session.CredentialCookie, session.CredentialBearer} {
		got, err := session.ParseCredential(kind, wire)
		token, _ := session.ParseToken(wire)
		want, _ := session.NewCredential(kind, token)
		key, _ := session.NewDigestKey(1, make([]byte, 32))
		gotDigest, gotErr := got.Digest(key, "tenant-a")
		wantDigest, wantErr := want.Digest(key, "tenant-a")
		if err != nil || got.Kind() != kind || got.Kind() != want.Kind() || gotErr != nil || wantErr != nil || gotDigest != wantDigest {
			t.Fatal("a canonical wire was not selected exactly", kind, err)
		}
	}
	for name, wire := range map[string]string{"short": strings.Repeat("A", 42), "padded": strings.Repeat("A", 42) + "=", "trailing bits": strings.Repeat("A", 42) + "B"} {
		if got, err := session.ParseCredential(session.CredentialCookie, wire); !errors.Is(err, session.ErrInvalidToken) || got.Kind() != 0 {
			t.Fatal("a malformed wire was not refused exactly", name, err)
		}
	}
	if got, err := session.ParseCredential(session.CredentialKind(0), wire); !errors.Is(err, session.ErrInvalidInput) || got.Kind() != 0 {
		t.Fatal("an unknown transport was not refused exactly", err)
	}
}
