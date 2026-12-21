package session_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func canonicalRevokeOneBinding(source session.SessionSpec) identity.CommandBinding {
	binding := issueBinding(source)
	op := session.CanonicalRevokeOneOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return binding
}

func TestCanonicalRevokeOneRetainsOriginalEventAndCompleteImmutableSource(t *testing.T) {
	spec := sessionSpec(t)
	csrf, err := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, csrf)
	if err != nil {
		t.Fatal(err)
	}
	binding := canonicalRevokeOneBinding(spec)
	event := identity.LifecycleEventID("AgICAgICAgICAgICAgICAg")
	command, err := session.NewCanonicalRevokeOneCommand(binding, record, event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Lifetime(spec.IssuedAt.Add(spec.Remember.AbsoluteTTL() + 1)); err != session.ErrExpired {
		t.Fatal("fixture did not establish expired structural source", err)
	}
	projection, ok := command.CanonicalRevokeOne()
	if !ok || projection.Binding != binding || projection.EventID != event || !reflect.DeepEqual(projection.Session, record) {
		t.Fatal("original canonical intent changed")
	}
	restored, err := session.NewCanonicalRevokeOneCommand(projection.Binding, projection.Session, projection.EventID)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip, ok := restored.CanonicalRevokeOne()
	if !ok || !reflect.DeepEqual(roundtrip, projection) {
		t.Fatal("projection/reconstruction lost original intent")
	}
	projection.EventID = "AwMDAwMDAwMDAwMDAwMDAw"
	projection.Binding.RecordID = "other"
	projection.Session = session.Session{}
	again, _ := command.CanonicalRevokeOne()
	if again.EventID != event || again.Binding != binding || !reflect.DeepEqual(again.Session, record) {
		t.Fatal("caller mutated retained intent")
	}
	for _, change := range []identity.LifecycleEventID{"AwMDAwMDAwMDAwMDAwMDAw", "BAQEBAQEBAQEBAQEBAQEBA"} {
		other, err := session.NewCanonicalRevokeOneCommand(binding, record, change)
		if err != nil {
			t.Fatal(err)
		}
		projected, _ := other.CanonicalRevokeOne()
		if projected.EventID != change || projected.Binding != again.Binding || !reflect.DeepEqual(projected.Session, again.Session) {
			t.Fatal("event change was omitted or changed unrelated source")
		}
	}
	if _, ok := command.RevokeOne(); ok {
		t.Fatal("selected command silently downgraded to legacy revocation")
	}
	if _, ok := command.RevokeFamily(); ok {
		t.Fatal("selected command became family revocation")
	}
	if _, ok := command.RevokeSet(); ok {
		t.Fatal("selected command became set revocation")
	}
	if _, ok := command.Issue(); ok {
		t.Fatal("selected command became issuance")
	}
	if _, ok := command.Rotation(); ok {
		t.Fatal("selected command became rotation")
	}
	if _, ok := command.Update(); ok {
		t.Fatal("selected command became metadata update")
	}
	if err := command.ValidateIssueAt(spec.IssuedAt); err != session.ErrInvalidSessionCommand {
		t.Fatal("selected intent granted issuance", err)
	}
	if _, ok := (session.SessionCommand{}).CanonicalRevokeOne(); ok {
		t.Fatal("zero command selected canonical publication")
	}
	if _, err := json.Marshal(command); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("implicit command export was enabled", err)
	}
	if _, err := command.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("implicit text export was enabled", err)
	}
	if got := fmt.Sprintf("%#v", command); got != "session.SessionCommand(redacted)" {
		t.Fatal("diagnostics disclosed canonical intent")
	}
}

func TestCanonicalRevokeOneKeepsLegacyProjectionAndSelectionIndependent(t *testing.T) {
	spec := sessionSpec(t)
	record, _ := session.NewSession(spec)
	legacyOperation := session.RevokeOneOperation()
	wantLegacy := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one", SchemaID: "session-revoke-one", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if legacyOperation != wantLegacy {
		t.Fatal("legacy mapping declaration changed")
	}
	binding := issueBinding(spec)
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = legacyOperation.OperationID, legacyOperation.SchemaID, legacyOperation.SchemaVersion
	legacy, err := session.NewRevokeOneCommand(binding, record)
	if err != nil {
		t.Fatal(err)
	}
	projection, ok := legacy.RevokeOne()
	if !ok || projection.Binding != binding || !reflect.DeepEqual(projection.Session, record) {
		t.Fatal("legacy revocation intent changed")
	}
	if _, ok := legacy.CanonicalRevokeOne(); ok {
		t.Fatal("legacy constructor selected event publication")
	}
	if _, err := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg"); err != session.ErrInvalidSessionCommand {
		t.Fatal("legacy binding silently selected canonical profile", err)
	}
	if _, err := session.NewRevokeOneCommand(canonicalRevokeOneBinding(spec), record); err != session.ErrInvalidSessionCommand {
		t.Fatal("selected binding silently downgraded to legacy", err)
	}
}

func TestCanonicalRevokeOneRejectsInvalidSelectedIdentityAndBinding(t *testing.T) {
	spec := sessionSpec(t)
	record, _ := session.NewSession(spec)
	binding := canonicalRevokeOneBinding(spec)
	for _, event := range []identity.LifecycleEventID{"", "bad", "AAAAAAAAAAAAAAAAAAAAAA", identity.LifecycleEventID(binding.CommandID), identity.LifecycleEventID(strings.Repeat("a", 23)), "AgICAgICAgICAgICAgICAg==", "AgICAgICAgICAgICAgICA!"} {
		command, err := session.NewCanonicalRevokeOneCommand(binding, record, event)
		if err != session.ErrInvalidSessionCommand {
			t.Fatal("invalid original event identity accepted", err)
		}
		if _, ok := command.CanonicalRevokeOne(); ok {
			t.Fatal("invalid event identity retained partial intent")
		}
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.OperationID = session.RevokeFamilyOperation().OperationID },
		func(b *identity.CommandBinding) { b.SchemaID = session.RevokeOneOperation().SchemaID },
		func(b *identity.CommandBinding) { b.SchemaVersion++ },
		func(b *identity.CommandBinding) { b.TenantID = "foreign" },
		func(b *identity.CommandBinding) { b.UserID = "foreign" },
		func(b *identity.CommandBinding) { b.RecordID = spec.FamilyID },
		func(b *identity.CommandBinding) { b.CommandID = "bad" },
	} {
		bad := binding
		mutate(&bad)
		if _, err := session.NewCanonicalRevokeOneCommand(bad, record, "AgICAgICAgICAgICAgICAg"); err != session.ErrInvalidSessionCommand {
			t.Fatal("misbound canonical intent accepted", err)
		}
	}
	if _, err := session.NewCanonicalRevokeOneCommand(binding, session.Session{}, "AgICAgICAgICAgICAgICAg"); err != session.ErrInvalidSessionCommand {
		t.Fatal("zero target accepted", err)
	}
	spec.Version = math.MaxUint64
	authority := authoritySpec()
	authority.Session.Version = spec.Version
	spec.Authority, _ = session.NewAuthoritySnapshot(authority)
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg"); err != session.ErrInvalidSessionCommand {
		t.Fatal("unrepresentable source successor accepted", err)
	}
	spec.Version--
	authority.Session.Version = spec.Version
	spec.Authority, _ = session.NewAuthoritySnapshot(authority)
	record, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg"); err != nil {
		t.Fatal("representable source successor rejected", err)
	}
}
