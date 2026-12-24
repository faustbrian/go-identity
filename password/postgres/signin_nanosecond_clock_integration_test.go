//go:build integration

package passwordpostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// nanosecondSigninClock reads the wall clock with sub-microsecond digits,
// as time.Now does on Linux, independent of the host running the test.
type nanosecondSigninClock struct{}

func (nanosecondSigninClock) Now() time.Time {
	return time.Now().UTC().Truncate(time.Microsecond).Add(123 * time.Nanosecond)
}

// The signin proof and session times are stored and compared at microsecond
// precision, so a nanosecond clock must still stamp microsecond-exact ones.
func TestPasswordSigninStampsMicrosecondTimesUnderNanosecondClock(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "password signin nanosecond clock", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
		_, config := publicSigninFixture(t, pool, signup.Repository.HashPolicy, signup.Screening.Primitive, signup.Screening.DummyHash, signup.Session, profile)
		config.Issuance.Clock = nanosecondSigninClock{}
		service, err := NewSigninService(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.Signin(ctx, passwordLastLoginMethodRequest(t, ctx, pool, config))
		if err != nil || result.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("nanosecond clock refused a genuine signin", err)
		}
		spec, err := result.Issuance.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		for name, at := range map[string]time.Time{"proof issued": spec.Authentication.Proof.IssuedAt, "proof expiry": spec.Authentication.Proof.ExpiresAt, "session issued": spec.IssuedAt, "last activity": spec.LastActivityAt} {
			if at.Nanosecond()%1000 != 0 {
				t.Errorf("%s carries sub-microsecond precision: %s", name, at)
			}
		}
	})
}
