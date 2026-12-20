package reference

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/password"
)

func TestAdminPasswordSetRequiresExplicitNativeComposition(t *testing.T) {
	if err := validateAdminPasswordSetSelection(StoreConfiguration{}); err != nil {
		t.Fatal(err)
	}
	if err := validateAdminPasswordSetSelection(StoreConfiguration{AdminPasswordSet: &AdminPasswordSetConfiguration{}}); err == nil {
		t.Fatal("missing current password/TOTP owners accepted")
	}
	if handle, err := (FeatureSet{}).AdminPasswordSet(); err == nil || handle != nil {
		t.Fatal("unselected graph exposed authority")
	}
	for _, handle := range []*AdminPasswordSetService{nil, {}} {
		out, err := handle.Set(context.Background(), password.KeyedAdminPasswordSetRequest{})
		if err == nil || out.CredentialVersion != 0 {
			t.Fatal("missing graph authority fabricated success")
		}
	}
}
