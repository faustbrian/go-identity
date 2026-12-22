//go:build integration

package reference_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	webauthn "github.com/faustbrian/go-webauthn"
)

func TestReferencePostgresPasskeyRS256CompatibilityHTTP(t *testing.T) {
	// This explicit compatibility selection does not change the default
	// ES256 profile. The existing HTTPS journey exercises real signup, signin,
	// session reads, CSRF/origin denial, UV rename, second-key enrollment and
	// last-recovery-key deletion denial through the public Reference graph.
	for _, profile := range []struct {
		name       string
		algorithms []webauthn.Algorithm
	}{
		{"RS256", []webauthn.Algorithm{webauthn.RS256}},
		{"mixed-RS-first", []webauthn.Algorithm{webauthn.RS256, webauthn.ES256}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferencePasskeyStandalone(t, false, standalonePasskeyJourney{
				algorithms: profile.algorithms, management: true, httpManagement: true,
				enrollment: true, enrollmentTransport: session.CredentialCookie, httpEnrollment: true,
				sessionDeletion: true, httpDeletion: true,
			})
		})
	}
}

// TestReferencePostgresPasskeyDefaultDeniesRS256HTTP keeps the nil ES256
// default: a genuine RSA registration for the original challenge is refused
// without effects, and the same ceremony then completes with an ES256 key.
func TestReferencePostgresPasskeyDefaultDeniesRS256HTTP(t *testing.T) {
	proveReferencePasskeyStandalone(t, false, standalonePasskeyJourney{})
}

// Every signup journey whose profile leaves RS256 unselected runs this before
// its genuine completion of the same ceremony.
func proveReferencePasskeyUnselectedRS256Denial(t *testing.T, ctx context.Context, pool *database.Pool, original map[string]any, challenge string, call func(any) passkeyDeletionHTTPObservation) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	proveReferencePasskeyRegistrationDenied(t, ctx, pool, original, referencePasskeyRegistration(t, key, id, challenge), call, "unselected RS256 HTTP signup registered an RSA key")
}
