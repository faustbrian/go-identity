package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func trustedDeviceCompletionFixture(t testing.TB) session.Session {
	t.Helper()
	original := trustedDeviceRecordFixture(t, true)
	s, _ := original.Bindings()
	s.Version, s.FamilyVersion = 1, 1
	a, _ := s.Authority.Bindings()
	a.Session.Version, a.SessionFamily.Version = 1, 1
	var err error
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	csrf, _ := original.CSRFState().Bindings()
	csrf.Binding.SessionVersion = 1
	state, err := session.NewCSRFState(csrf)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDeviceAndCSRF(s, original.TrustedDeviceAuthentication(), state)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestTrustedDeviceCompletionMappingIsSeparateFromFreshMFA(t *testing.T) {
	record := trustedDeviceCompletionFixture(t)
	fields, err := TrustedDeviceCompletionSessionFields(record)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := record.Bindings()
	d, _ := record.TrustedDeviceAuthentication().Bindings()
	op := trustedDeviceCompletionSessionOperation()
	fixture, _ := mfaCompletionMappingFixture(t, true)
	b := fixture.Binding
	b.CommandID, b.TenantID, b.OperationID, b.SchemaID, b.SchemaVersion = d.CommandID, s.TenantID, op.OperationID, op.SchemaID, 1
	b.UserID, b.RecordID = "", ""
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := TrustedDeviceCompletionSession(command)
	if err != nil {
		t.Fatal("complete password/device session cannot be frozen", err)
	}
	want, _, _ := encodeRecord(record)
	got, _, _ := encodeRecord(loaded)
	if string(want) != string(got) || loaded.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("mapping changed original primary or invented fresh-factor authority")
	}
	if _, err := MFATOTPCompletionSession(command); err == nil {
		t.Fatal("trusted device entered the TOTP completion reader")
	}
	for _, mode := range []string{"foreign command", "wrong operation", "mixed result", "noncanonical", "not bytes"} {
		t.Run(mode, func(t *testing.T) {
			p, _ := command.Feature()
			switch mode {
			case "foreign command":
				p.Binding.CommandID = "CQkJCQkJCQkJCQkJCQkJCQ"
			case "wrong operation":
				p.Operation = mfaTOTPCompletionSessionOperation()
				p.Binding.OperationID, p.Binding.SchemaID = p.Operation.OperationID, p.Operation.SchemaID
			case "mixed result":
				p.Fields = append(p.Fields, identity.FeatureField{Name: "session.result.session.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "other"}})
			case "noncanonical":
				p.Fields[0].Value.Bytes = append(p.Fields[0].Value.Bytes, ' ')
			case "not bytes":
				p.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "not a record"}
			}
			changed, err := identity.NewFeatureCommand(p)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := TrustedDeviceCompletionSession(changed); err == nil {
				t.Fatal("substituted device session accepted")
			}
		})
	}
}
