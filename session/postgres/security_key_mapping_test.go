package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func securityKeyMappingFixture(t testing.TB, csrf bool) identity.FeatureCommandSpec {
	t.Helper()
	base, _ := mfaCompletionMappingProfile(t, csrf, true)
	base.Binding.OperationID, base.Binding.SchemaID = "identity.mfa.security-key-assert-verify", "mfa-security-key-assert-verify"
	base.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: base.Binding.OperationID, SchemaID: base.Binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	var err error
	base.Fields, err = MFASecurityKeyCompletionSessionFields(securityKeyRecordFixture(t, csrf))
	if err != nil {
		t.Fatal(err)
	}
	return base
}

func TestSecurityKeyMFACompletionMappingRetainsExhaustiveOriginalScope(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		spec := securityKeyMappingFixture(t, csrf)
		command, err := identity.NewFeatureCommand(spec)
		if err != nil {
			t.Fatal(err)
		}
		got, err := MFASecurityKeyCompletionSession(command)
		if err != nil {
			t.Fatal("selected password/security-key session mapping unavailable", err)
		}
		expected, _, _ := encodeRecord(securityKeyRecordFixture(t, csrf))
		actual, _, _ := encodeRecord(got)
		if !bytes.Equal(expected, actual) {
			t.Fatal("security-key mapping lost primary/factor/child/remember/CSRF scope")
		}
		for i := range spec.Fields {
			partial := spec
			partial.Fields = append(spec.Fields[:i:i], spec.Fields[i+1:]...)
			command, err := identity.NewFeatureCommand(partial)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := MFASecurityKeyCompletionSession(command); err == nil {
				t.Fatalf("security-key mapping accepted missing original field %s", spec.Fields[i].Name)
			}
		}
		for _, decode := range []func(identity.Command) (session.Session, error){MFATOTPCompletionSession, MFAOTPCompletionSession, MFARecoveryCompletionSession} {
			if _, err := decode(command); err == nil {
				t.Fatal("security-key assertion entered another factor mapping")
			}
		}
	}
}

func TestSecurityKeyMFACompletionMappingRejectsOtherMethodsAndRetargeting(t *testing.T) {
	for _, method := range []string{"totp", "otp", "recovery-code"} {
		spec, record := mfaCompletionMappingMethod(t, true, true, method)
		if _, err := MFASecurityKeyCompletionSessionFields(record); err == nil {
			t.Fatal("security-key fields accepted another enrolled method", method)
		}
		command, err := identity.NewFeatureCommand(spec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := MFASecurityKeyCompletionSession(command); err == nil {
			t.Fatal("security-key mapping accepted another operation", method)
		}
	}
	for _, change := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other" },
		func(s *identity.FeatureCommandSpec) { s.Binding.CommandID = "BwcHBwcHBwcHBwcHBwcHBw" },
		func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, identity.FeatureField{Name: "session.result.extra", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "unexpected"}})
		},
	} {
		spec := securityKeyMappingFixture(t, true)
		change(&spec)
		command, err := identity.NewFeatureCommand(spec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := MFASecurityKeyCompletionSession(command); err == nil {
			t.Fatal("security-key mapping accepted retargeted or noncanonical scope")
		}
	}
}
