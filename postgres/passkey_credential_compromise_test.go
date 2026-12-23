package postgres

import (
	"context"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPasskeyCredentialCompromiseBindsOwnPrefixAndProfile(t *testing.T) {
	c := identity.CredentialRef{ID: "passkey", TenantID: "tenant", UserID: "user", Kind: identity.CredentialPasskey, Owner: "passkey", Version: 7}
	a := UserAuthorityAdmission{UserAuthorityVersion: 11, IdentifierAuthorityVersion: 13, CredentialAuthorityVersion: 17}
	fields, err := PasskeyCredentialCompromiseFields(c, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range fields {
		if !strings.HasPrefix(field.Name, "passkey-compromise-reference.") {
			t.Fatal("compromise fields share the removal namespace", field.Name)
		}
	}
	s := identity.FeatureCommandSpec{Binding: identity.CommandBinding{TenantID: c.TenantID, UserID: c.UserID, RecordID: string(c.ID)}, Fields: fields}
	if !passkeyRetirementMatches(passkeyCompromiseProfile, s, c, a) {
		t.Fatal("original compromise reference and epochs were lost")
	}
	// Removal fields cannot stand in for compromise intent, or the reverse.
	if passkeyRetirementMatches(passkeyRemovalProfile, s, c, a) {
		t.Fatal("compromise intent satisfied removal")
	}
	removal, err := PasskeyCredentialRemovalFields(c, a)
	if err != nil {
		t.Fatal(err)
	}
	if passkeyRetirementMatches(passkeyCompromiseProfile, identity.FeatureCommandSpec{Binding: s.Binding, Fields: removal}, c, a) {
		t.Fatal("removal intent satisfied compromise")
	}
	invalid := c
	invalid.Version = ^uint64(0)
	if got, err := PasskeyCredentialCompromiseFields(invalid, a); err == nil || got != nil {
		t.Fatal("unrepresentable successor returned compromise intent")
	}
	if err := (Work{}).CompromisePasskeyCredential(context.Background(), nil, identity.Command{}, c, a); err == nil {
		t.Fatal("zero Work admitted compromise")
	}
	if err := (Work{}).CheckCompromisedPasskeyCredential(context.Background(), nil, identity.Command{}, c, a); err == nil {
		t.Fatal("zero Work admitted compromised successor")
	}
}
