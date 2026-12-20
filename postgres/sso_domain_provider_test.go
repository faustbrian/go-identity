package postgres

import (
	"encoding/json"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestSSODomainProviderIntentPreservesOriginalScopeAndRejectsPartialBinding(t *testing.T) {
	spec, original := domainChallengeCommandFixture(t)
	legacy, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	bound := original
	bound.ProviderID, bound.ProviderVersion = "configured-provider", 1
	spec.Fields, err = SSODomainChallengeFields(bound)
	if err != nil {
		t.Fatal("complete provider-bound intent rejected", err)
	}
	command, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	got, valid := SSODomainChallengeCommandIntent(command)
	if !valid || got != bound {
		t.Fatal("native command lost actual provider binding")
	}
	bound.ProviderID, bound.ProviderVersion = "", 0
	restored, err := json.Marshal(bound)
	if err != nil || string(legacy) != string(restored) {
		t.Fatal("empty provider selection changed legacy original bytes", err)
	}
	for _, partial := range []SSODomainChallengeIntent{
		func() SSODomainChallengeIntent { x := original; x.ProviderID = "configured-provider"; return x }(),
		func() SSODomainChallengeIntent { x := original; x.ProviderVersion = 1; return x }(),
	} {
		if _, err := SSODomainChallengeFields(partial); err == nil {
			t.Fatal("partial provider scope admitted")
		}
	}
}
