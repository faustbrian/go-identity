//go:build integration

package postgres_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// nanosecondClock reads the system time with sub-microsecond digits, as
// time.Now does on Linux.
type nanosecondClock struct{}

func (nanosecondClock) Now() time.Time {
	return time.Now().Truncate(time.Microsecond).Add(123 * time.Nanosecond)
}

// Session admission on a nanosecond clock must still hand API-key creation a
// microsecond-exact deadline, or every self-service issuance on Linux fails.
func TestGenuineUserCreationUnderNanosecondSessionClock(t *testing.T) {
	f := setupNativeConsumerWithSessionClock(t, nil, nanosecondClock{})
	service, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("nanosecond-session-clock-create"))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := service.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "linux automation", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.44"})
	if err != nil {
		t.Fatal("creation refused a nanosecond session admission", err)
	}
	if _, ok := issued.Record(); !ok {
		t.Fatal("creation returned no record")
	}
}
