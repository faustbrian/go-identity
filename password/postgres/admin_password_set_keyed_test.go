package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
)

func TestKeyedAdminPasswordSetRejectsMissingNativeAuthority(t *testing.T) {
	if owner, err := NewKeyedAdminPasswordSetService(nil, KeyedAdminPasswordSetConfig{}, nil); err == nil || owner != nil {
		t.Fatal("missing administrative authority admitted")
	}
	for _, owner := range []*KeyedAdminPasswordSetService{nil, {}} {
		out, err := owner.Set(context.Background(), password.KeyedAdminPasswordSetRequest{})
		if err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.CredentialVersion != 0 {
			t.Fatal("zero keyed owner fabricated a transition")
		}
	}
}
