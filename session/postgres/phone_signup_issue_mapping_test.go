package postgres

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestPhoneSignupSessionMappingPreservesVerifiedPhoneAndOriginalScope(t *testing.T) {
	feature, record := otpSigninMappingFixture(t, true, true)
	spec, _ := record.Bindings()
	metadata, _ := record.OTPAuthentication().Bindings()
	metadata.IdentifierKind = identity.IdentifierPhone
	phone, _ := session.NewOTPAuthentication(metadata)
	record, err := session.NewSessionWithOTPAndCSRF(spec, phone, record.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	feature.Binding.OperationID, feature.Binding.SchemaID = "identity.phone.verify", "identity.phone.verify.signup.native-v1"
	feature.Binding.RecordID = string(feature.Binding.CommandID)
	feature.Operation = phoneSignupSessionOperation()
	feature.Fields, err = PhoneSignupSessionFields(record)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(feature)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := PhoneSignupSession(command)
	before, _, _ := encodeRecord(record)
	after, _, _ := encodeRecord(decoded)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("phone signup did not round-trip exact session", err)
	}
	if _, err := OTPSigninSession(command); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("signup command decoded as signin", err)
	}
	feature.Operation.OperationID, feature.Operation.SchemaID = "identity.phone.signin", "identity.phone.signin.native-v1"
	feature.Binding.OperationID, feature.Binding.SchemaID = feature.Operation.OperationID, feature.Operation.SchemaID
	feature.Binding.RecordID = ""
	feature.Operation.RecordRequirement = identity.FeatureRecordOmitted
	command, _ = identity.NewFeatureCommand(feature)
	if _, err := PhoneSignupSession(command); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("signin decoded as signup", err)
	}
}

func TestPhoneSignupSessionFieldsRejectEmailOTP(t *testing.T) {
	_, record := otpSigninMappingFixture(t, true, true)
	spec, _ := record.Bindings()
	metadata, _ := record.OTPAuthentication().Bindings()
	metadata.IdentifierKind = identity.IdentifierEmail
	email, _ := session.NewOTPAuthentication(metadata)
	record, _ = session.NewSessionWithOTPAndCSRF(spec, email, record.CSRFState())
	if _, err := PhoneSignupSessionFields(record); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("signup accepted email OTP", err)
	}
}
