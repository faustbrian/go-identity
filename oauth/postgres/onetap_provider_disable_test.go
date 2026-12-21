package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestOneTapProviderAuthorityRejectsAbsentOwnerAndRedactsSelection(t *testing.T) {
	if selected, err := NewOneTapProviderAuthority(nil, ProviderAuthorityKey{}, 1); err == nil || selected != nil {
		t.Fatal("absent authority created a selected epoch")
	}
	selection := &OneTapProviderAuthority{original: func() oneTapProviderSelection {
		return oneTapProviderSelection{key: ProviderAuthorityKey{ProviderID: "private-provider"}, epoch: 19}
	}}
	if got := fmt.Sprintf("%+v", selection); got != "postgres.OneTapProviderAuthority(redacted)" {
		t.Fatal("selection formatting disclosed policy")
	}
	if wire, err := json.Marshal(selection); err == nil || len(wire) != 0 {
		t.Fatal("selection serialized policy")
	}
	if output := fmt.Sprintf("%+v", struct{ selection OneTapProviderAuthority }{*selection}); strings.Contains(output, "private-provider") {
		t.Fatal("nested selection formatting disclosed policy")
	}
}
