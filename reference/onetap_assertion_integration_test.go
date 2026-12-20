//go:build integration

package reference_test

import (
	"crypto/rsa"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

// Reuses the real selected Start/callback/session/get/logout/replay journey with
// a generic signed test issuer, not a named provider driver or live endpoint.
func TestReferencePostgresConfiguredOneTapAssertionHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapAssertion: true}, true)
}

func configureReferenceOneTapAssertion(t *testing.T, c *reference.StoreConfiguration, origin string) *rsa.PrivateKey {
	return configureReferenceOneTapProfile(t, c, origin, true)
}
