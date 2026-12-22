package ssohttp

import (
	"bytes"
	"os"
	"testing"
)

// The unselected credentials-rotate and update wires must stay byte-identical
// to the definitions published before the enabled-cutover and SAML-update
// selections existed. The
// goldens were produced by the prior implementation.
func TestUnselectedWireDefinitionsAreByteIdentical(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2", "saml"} {
		want, err := os.ReadFile("testdata/provider_credentials_rotate_wire_" + protocol + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if got := providerCredentialsRotateWire("__Host-identity_session", protocol, false).Definition; !bytes.Equal(got, want) {
			t.Fatal("unselected credentials-rotate wire changed", protocol)
		}
	}
	want, err := os.ReadFile("testdata/provider_update_wire.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := providerUpdateWire("__Host-identity_session", false).Definition; !bytes.Equal(got, want) {
		t.Fatal("unselected provider update wire changed")
	}
}
