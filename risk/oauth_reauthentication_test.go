package risk

import (
	"errors"
	"reflect"
	"testing"
)

func TestOAuthReauthenticationRiskIsAnExplicitProtectedSelection(t *testing.T) {
	original := testPolicy(t)
	selected, err := original.WithOAuthReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	protected, err := selected.Admit("identity.password.change")
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []Action{"identity.oauth.reauthentication-start", "identity.oauth.reauthenticate"} {
		unselected, err := original.Admit(operation)
		if err != nil || unselected.Preflight != Deny {
			t.Fatal("option was enabled in the original policy", operation, err)
		}
		a, err := selected.Admit(operation)
		if err != nil || a.Operation != operation || a.Preflight != "" || !reflect.DeepEqual(a.Profile, protected.Profile) || a.Profile.Phase != ReserveWithCommand {
			t.Fatal("the explicitly selected operation did not reserve the exact protected profile", operation, err)
		}
	}
	for _, operation := range []Action{"identity.oauth.signin-start", "identity.oauth.callback", "identity.account.link-start"} {
		before, err := original.Admit(operation)
		after, selectedErr := selected.Admit(operation)
		if err != nil || selectedErr != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("opt-in changed an existing operation", operation, err, selectedErr)
		}
	}
	if _, err := selected.Admit("identity.oauth.reauthentication-callback"); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("capability purpose was aliased to an operation", err)
	}
}
