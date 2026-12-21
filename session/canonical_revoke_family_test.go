package session_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func canonicalFamilyBinding() identity.CommandBinding {
	op := session.CanonicalRevokeFamilyOperation()
	return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", UserID: "AwMDAwMDAwMDAwMDAwMDAw", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyID: "family-revoke", PolicyVersion: 9, CorrelationID: "BQUFBQUFBQUFBQUFBQUFBQ"}
}

func TestCanonicalRevokeFamilyRetainsOriginalEventAndClosedVariant(t *testing.T) {
	binding := canonicalFamilyBinding()
	event := identity.LifecycleEventID("BgYGBgYGBgYGBgYGBgYGBg")
	command, err := session.NewCanonicalRevokeFamilyCommand(binding, 7, event)
	if err != nil {
		t.Fatal(err)
	}
	projection, ok := command.CanonicalRevokeFamily()
	if !ok || projection.Binding != binding || projection.ExpectedVersion != 7 || projection.EventID != event {
		t.Fatal("original family/event/version intent changed")
	}
	projection.Binding.RecordID, projection.ExpectedVersion, projection.EventID = "other", 8, "BwcHBwcHBwcHBwcHBwcHBw"
	again, _ := command.CanonicalRevokeFamily()
	if again.Binding != binding || again.ExpectedVersion != 7 || again.EventID != event {
		t.Fatal("projection aliases retained canonical family intent")
	}
	restored, err := session.NewCanonicalRevokeFamilyCommand(again.Binding, again.ExpectedVersion, again.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := restored.CanonicalRevokeFamily(); !ok || got != again {
		t.Fatal("canonical family reconstruction lost original intent")
	}
	if _, ok := command.RevokeFamily(); ok {
		t.Fatal("canonical command downgraded and lost original event")
	}
	if _, ok := command.CanonicalRevokeOne(); ok {
		t.Fatal("family command selected single-session revocation")
	}
	if _, ok := command.RevokeSet(); ok {
		t.Fatal("family command selected user-wide revocation")
	}
	if _, ok := (session.SessionCommand{}).CanonicalRevokeFamily(); ok {
		t.Fatal("zero command selected family publication")
	}
	if _, err := json.Marshal(command); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("canonical intent serialized implicitly", err)
	}
	if _, err := command.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("canonical intent exported as text", err)
	}
	if got := fmt.Sprintf("%#v", command); got != "session.SessionCommand(redacted)" {
		t.Fatal("diagnostics disclosed family intent")
	}
}

func TestCanonicalRevokeFamilyRejectsInvalidEventBindingAndSuccessor(t *testing.T) {
	binding := canonicalFamilyBinding()
	for _, event := range []identity.LifecycleEventID{"", "bad", "AAAAAAAAAAAAAAAAAAAAAA", identity.LifecycleEventID(binding.CommandID), identity.LifecycleEventID(strings.Repeat("a", 23)), "BgYGBgYGBgYGBgYGBgYGBg=="} {
		command, err := session.NewCanonicalRevokeFamilyCommand(binding, 7, event)
		if !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("invalid original event accepted", err)
		}
		if _, ok := command.CanonicalRevokeFamily(); ok {
			t.Fatal("invalid event retained partial family intent")
		}
	}
	for _, version := range []uint64{0, math.MaxUint64} {
		if _, err := session.NewCanonicalRevokeFamilyCommand(binding, version, "BgYGBgYGBgYGBgYGBgYGBg"); !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("unrepresentable family transition accepted")
		}
	}
	if _, err := session.NewCanonicalRevokeFamilyCommand(binding, math.MaxUint64-1, "BgYGBgYGBgYGBgYGBgYGBg"); err != nil {
		t.Fatal("last representable family successor denied", err)
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.OperationID = session.RevokeOneOperation().OperationID },
		func(b *identity.CommandBinding) { b.SchemaID = session.RevokeFamilyOperation().SchemaID },
		func(b *identity.CommandBinding) { b.SchemaVersion++ },
		func(b *identity.CommandBinding) { b.RecordID = "" },
		func(b *identity.CommandBinding) { b.TenantID = "" },
		func(b *identity.CommandBinding) { b.CommandID = "bad" },
	} {
		bad := binding
		mutate(&bad)
		if _, err := session.NewCanonicalRevokeFamilyCommand(bad, 7, "BgYGBgYGBgYGBgYGBgYGBg"); !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("misbound canonical family command accepted", err)
		}
	}
}

func TestCanonicalRevokeFamilyKeepsLegacySelectionIndependent(t *testing.T) {
	selected := canonicalFamilyBinding()
	legacy := selected
	op := session.RevokeFamilyOperation()
	legacy.OperationID, legacy.SchemaID, legacy.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	command, err := session.NewRevokeFamilyCommand(legacy, 7)
	if err != nil {
		t.Fatal(err)
	}
	if projection, ok := command.RevokeFamily(); !ok || projection.Binding != legacy || projection.ExpectedVersion != 7 {
		t.Fatal("legacy family command changed")
	}
	if _, ok := command.CanonicalRevokeFamily(); ok {
		t.Fatal("legacy command silently selected canonical publication")
	}
	if _, err := session.NewCanonicalRevokeFamilyCommand(legacy, 7, "BgYGBgYGBgYGBgYGBgYGBg"); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("legacy schema selected canonical event")
	}
	if _, err := session.NewRevokeFamilyCommand(selected, 7); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("canonical schema downgraded to legacy command")
	}
	if selected.OperationID != legacy.OperationID || selected.SchemaID == legacy.SchemaID {
		t.Fatal("selected schema changed original family purpose")
	}
}
