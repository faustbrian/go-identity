package anonymoushttp_test

import (
	"encoding/json"
	"slices"
	"testing"

	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
)

func TestAnonymousWireDeclaresEachRouteHeadersExactly(t *testing.T) {
	signin, _, _ := signinFixture(t)
	deletion, _, _, _ := deletionFixture(t)
	upgrade, _, _, _ := upgradeFixture(t)
	feature, err := anonymoushttp.NewFeature(anonymoushttp.FeatureConfig{Signin: &signin, Deletion: &deletion, Upgrade: &upgrade})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"identity.anonymous.signin":  {"Idempotency-Key", "Origin"},
		"identity.anonymous.delete":  {"Idempotency-Key", "Origin", "X-CSRF-Token"},
		"identity.anonymous.upgrade": {"Idempotency-Key", "Origin", "X-CSRF-Token", "X-Target-CSRF-Token"},
	}
	seen := 0
	for _, op := range feature.Operations() {
		names, ok := want[op.Record.OperationID]
		if !ok || op.Wire == nil {
			t.Fatal("unexpected anonymous operation", op.Record.OperationID)
		}
		var definition struct {
			Parameters []struct {
				Name string `json:"name"`
			} `json:"parameters"`
		}
		if err := json.Unmarshal(op.Wire.Definition, &definition); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range definition.Parameters {
			got = append(got, p.Name)
		}
		slices.Sort(got)
		if !slices.Equal(got, names) {
			t.Fatal("an anonymous route declared the wrong headers", op.Record.OperationID, got)
		}
		seen++
	}
	if seen != 3 {
		t.Fatal("the anonymous feature lost a route", seen)
	}
}
