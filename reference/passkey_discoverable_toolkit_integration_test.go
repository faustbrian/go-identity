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

const referencePasskeyDiscoverableToolkitBinary = "IDENTITYTEST_REFERENCE_PASSKEY_DISCOVERABLE_LOGIN_BINARY"

func TestReferencePostgresDiscoverablePasskeyLoginToolkit(t *testing.T) {
	binary := os.Getenv(referencePasskeyDiscoverableToolkitBinary)
	if binary == "" {
		t.Skip("no isolated identitytest usernameless passkey login binary supplied")
	}
	var consumed bool
	proveReferencePasskeyStandalone(t, false, standalonePasskeyJourney{
		afterSignup: func(t *testing.T, ctx context.Context, server *httptest.Server, origin, cookieName string, user identity.UserID, sign func(string) []byte) {
			t.Helper()
			if consumed {
				t.Fatal("usernameless toolkit reused its enrolled authenticator")
			}
			runReferencePasskeyDiscoverableToolkit(t, ctx, binary, server, origin, cookieName, user, sign)
			consumed = true
		},
	})
	if !consumed {
		t.Fatal("standalone signup did not exercise the external usernameless toolkit")
	}
}

func runReferencePasskeyDiscoverableToolkit(t *testing.T, ctx context.Context, binary string, server *httptest.Server,
	origin, cookieName string, user identity.UserID, sign func(string) []byte,
) {
	t.Helper()
	if server == nil || server.Certificate() == nil || !referenceAdminInventoryLoopbackOrigin(server.URL) || origin != "https://identity.example" || cookieName != "__Host-session" || user == "" {
		t.Fatal("external usernameless login requires the original verified loopback graph and enrolled account")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	input := struct {
		Endpoint, CeremonyOrigin, Certificate string
		TenantID, UserID, CookieName          string
	}{
		Endpoint: server.URL, CeremonyOrigin: origin, Certificate: string(certificate),
		TenantID: otpTenant, UserID: string(user), CookieName: cookieName,
	}
	runExternalPasskeyMutation(t, ctx, binary, input, sign, "TestReferencePasskeyDiscoverableLoginLoopback",
		"IDENTITYTEST_REFERENCE_PASSKEY_DISCOVERABLE_LOGIN_STDIN", "identitytest passkey discoverable login verified", "reference_passkey_discoverable_login_test.go:")
}
