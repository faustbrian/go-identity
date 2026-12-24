package postgres

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The single widening admits exactly the frozen consumer set, bounds its lock
// wait, and refuses an invalid allocation.
func TestUserAnonymizeConsumerOwnerMigrationAdmitsEveryConsumer(t *testing.T) {
	for _, bad := range []UserAnonymizeConsumerOwnerMigrationSource{{}, {Version: 2, ValidationVersion: 2}, {Version: 3, ValidationVersion: 2}} {
		if steps, err := bad.Load(t.Context()); steps != nil || err == nil {
			t.Fatal("invalid owner widening allocation accepted", bad)
		}
	}
	steps, err := (UserAnonymizeConsumerOwnerMigrationSource{Version: 1, ValidationVersion: 2}).Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatal(err)
	}
	for _, step := range steps {
		if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='2s';") {
			t.Fatal("step lacks its lock bound", step.Name())
		}
	}
	_, widened, ok := strings.Cut(steps[0].UpSQL(), "ADD CONSTRAINT user_anonymize_consumer_applications_supported_owner")
	if !ok || !strings.Contains(steps[0].UpSQL(), "not the validated MFA predecessor") {
		t.Fatal("expansion lacks its predecessor guard or widened allowance")
	}
	for _, consumer := range identity.UserAnonymizeConsumers() {
		if strings.Count(widened, "'"+consumer+"'") != 1 {
			t.Fatal("owner widening does not admit consumer exactly once", consumer)
		}
	}
	if strings.Count(widened, "','") != len(identity.UserAnonymizeConsumers())-1 {
		t.Fatal("owner widening admits a consumer outside the frozen set")
	}
}
