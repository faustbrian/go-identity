package reference_test

import (
	"github.com/faustbrian/go-identity/reference"
	"testing"
)

func TestOIDCPhoneRequiresExplicitIssuer(t *testing.T) {
	if _, err := reference.ComposeStoresWithOAuthConfidentialOIDCPhone(reference.StoreConfiguration{}, reference.ReferenceDependencies{}); err == nil {
		t.Fatal("phone profile admitted absent issuer")
	}
}
