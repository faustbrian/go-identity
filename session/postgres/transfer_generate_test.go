package postgres

import (
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestTransferGenerationIntentRetainsExactTargetFlow(t *testing.T) {
	source, _, _ := identifierSessionFixture(t)
	spec, err := source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	target, err := session.NewSessionTransferTarget("https://target.example.test", spec.Audience, session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	flow := identity.PreAuthTransactionID("AQEBAQEBAQEBAQEBAQEBAQ")
	origin := "https://source.example.test"
	intent := func(id identity.PreAuthTransactionID) []identity.FeatureField {
		t.Helper()
		original, err := transferGenerationIntent(source, target, id, origin)
		fields, valid := original.Fields()
		if err != nil || !valid {
			t.Fatal("freeze transfer request", err)
		}
		return fields
	}
	first := intent(flow)
	if again := intent(flow); !reflect.DeepEqual(first, again) {
		t.Fatal("same transfer intent changed on retry")
	}
	other := intent("AgICAgICAgICAgICAgICAg")
	if reflect.DeepEqual(first, other) {
		t.Fatal("different target flow reused the original request key scope")
	}
	frozen, err := transferGenerationIntent(source, target, "not-a-flow", origin)
	if _, ok := frozen.Fields(); err == nil || ok {
		t.Fatal("invalid target flow acquired a native request intent")
	}
}
