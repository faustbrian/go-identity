package mfa_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-identity/mfa"
)

func TestSecurityKeyEnrollmentRequestsRedactCustody(t *testing.T) {
	const secret = "security-key-enrollment-secret"
	bearer := bearerauth.NewBearerCredential(secret)
	for name, value := range map[string]any{
		"options": mfa.SecurityKeyOptionsRequest{Session: bearer, Origin: secret, Network: secret},
		"verify":  mfa.SecurityKeyVerifyRequest{Session: bearer, CeremonyID: secret, Response: []byte(secret), Origin: secret},
	} {
		t.Run(name, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				if strings.Contains(fmt.Sprintf(verb, value), secret) {
					t.Fatalf("%s exposed custody", verb)
				}
			}
			if _, err := json.Marshal(value); err == nil {
				t.Fatal("request serialized")
			}
			if _, err := json.Marshal(map[string]any{"v": []any{value}}); err == nil {
				t.Fatal("nested request serialized")
			}
			var out bytes.Buffer
			slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "request", value)
			if strings.Contains(out.String(), secret) {
				t.Fatal("log exposed custody")
			}
		})
	}
	text, ok := any(mfa.SecurityKeyOptionsRequest{}).(interface{ MarshalText() ([]byte, error) })
	if !ok {
		t.Fatal("options request has no text guard")
	}
	if _, err := text.MarshalText(); err == nil {
		t.Fatal("options request text-serialized")
	}
	text, ok = any(mfa.SecurityKeyVerifyRequest{}).(interface{ MarshalText() ([]byte, error) })
	if !ok {
		t.Fatal("verify request has no text guard")
	}
	if _, err := text.MarshalText(); err == nil {
		t.Fatal("verify request text-serialized")
	}
}
