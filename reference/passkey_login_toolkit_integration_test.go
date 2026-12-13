//go:build integration

package reference_test

import (
	"context"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

const referencePasskeyLoginToolkitBinary = "IDENTITYTEST_REFERENCE_PASSKEY_LOGIN_BINARY"

func TestReferencePostgresIdentifiedPasskeyLoginToolkit(t *testing.T) {
	if os.Getenv(referencePasskeyLoginToolkitBinary) == "" {
		t.Skip("no isolated identitytest passkey login binary supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeyKeyed: true, passkeySessionHTTP: true, passkeyHTTP: true,
		passkeyLoginToolkit: true,
	}, true)
}

func runReferencePasskeyLoginToolkit(t *testing.T, ctx context.Context, binary string, server *httptest.Server,
	origin, identifier, cookieName string, user identity.UserID, sign func(string) []byte,
) {
	t.Helper()
	if server == nil || server.Certificate() == nil || !referenceAdminInventoryLoopbackOrigin(server.URL) || origin != "https://identity.example" || user == "" {
		t.Fatal("external passkey login requires the original verified loopback graph and selected account")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	input := struct {
		Endpoint, CeremonyOrigin, Certificate    string
		Identifier, TenantID, UserID, CookieName string
	}{
		Endpoint: server.URL, CeremonyOrigin: origin, Certificate: string(certificate),
		Identifier: identifier, TenantID: otpTenant, UserID: string(user), CookieName: cookieName,
	}
	runExternalPasskeyMutation(t, ctx, binary, input, sign, "TestReferencePasskeyLoginLoopback",
		"IDENTITYTEST_REFERENCE_PASSKEY_LOGIN_STDIN", "identitytest passkey login verified", "reference_passkey_login_test.go:")
}
