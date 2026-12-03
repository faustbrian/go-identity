package postgres

import (
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestCookieLabelIntentPreservesOnlyTheOriginalBearerAcrossVersionChange(t *testing.T) {
	req := CookieLabelCommandRequest{SessionID: "session-a", ExpectedVersion: 1, DeviceLabel: "Laptop"}
	spec := session.SessionSpec{TenantID: "tenant-a", UserID: "user-a", SessionID: req.SessionID, FamilyID: "family-a", Audience: "browser", Version: 1,
		Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{0x35}}}
	binding := identity.CommandBinding{SchemaID: "session-update", SchemaVersion: 1, PolicyID: "self", PolicyVersion: 1}
	project := func(source session.SessionSpec) []identity.FeatureField {
		t.Helper()
		intent, err := labelRequestIntent(req, source, binding)
		if err != nil {
			t.Fatal(err)
		}
		fields, _ := intent.Fields()
		return fields
	}
	want := project(spec)
	spec.Version++
	if got := project(spec); !reflect.DeepEqual(got, want) {
		t.Fatal("an in-place label change prevented replay with the same original credential")
	}
	old := spec.Lookup
	spec.Lookup.KeyVersion++
	if got := project(spec); reflect.DeepEqual(got, want) {
		t.Fatal("a replacement credential key namespace matched historical custody")
	}
	spec.Lookup = old
	spec.Lookup.Sum[0]++
	if got := project(spec); reflect.DeepEqual(got, want) {
		t.Fatal("a different credential digest matched historical custody")
	}
}
