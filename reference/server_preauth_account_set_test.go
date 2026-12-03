package reference

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestReferenceAccountSetBootstrapRejectsEquivalentLookupKeys(t *testing.T) {
	c, _, _ := serverFixture(t)
	selection := serverOTPSelection(t, c)
	key := func(letter string) session.DigestKey {
		t.Helper()
		out, err := session.NewDigestKey(7, []byte(strings.Repeat(letter, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	bootstrap := key("b")
	selection.HTTPPreAuth.AccountSetBootstrapKey = &bootstrap
	selection.HTTPPasswordSignin = &HTTPPasswordSigninConfiguration{}
	selection.Session = &SessionConfiguration{
		Native: sessionpg.SignOutServiceConfig{Validation: session.ServiceConfig{Audience: "service-a", LookupKeys: []session.DigestKey{key("s")}}},
		AccountSets: &SessionAccountSetConfiguration{
			Origin: identityhttp.Origin(selection.OTP.PreAuth.Origin), ContainerKeys: []session.DigestKey{key("c")},
		},
	}
	assertDenied := func() {
		t.Helper()
		got, err := composePreAuthHTTP(selection)
		var invalid identity.InvalidInputError
		if got != nil || !errors.As(err, &invalid) || invalid.Field != "reference_account_set_bootstrap" {
			t.Fatal("equivalent effective lookup key was accepted", err)
		}
	}
	containerKey := selection.Session.AccountSets.ContainerKeys[0]
	selection.Session.AccountSets.ContainerKeys[0] = key("b")
	assertDenied()
	selection.Session.AccountSets.ContainerKeys[0] = containerKey
	selection.Session.Native.Validation.LookupKeys[0] = key("b")
	assertDenied()
	selection.Session.Native.Validation.LookupKeys[0] = key("s")
	if got, err := composePreAuthHTTP(selection); err != nil || got == nil || got.accountSets == nil {
		t.Fatal("independent bootstrap key did not select the feature", err)
	}
}
