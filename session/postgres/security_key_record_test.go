package postgres

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func securityKeyRecordFixture(t testing.TB, csrf bool) session.Session {
	t.Helper()
	_, original := mfaCompletionMappingProfile(t, csrf, true)
	spec, _ := original.Bindings()
	provenance, _ := original.MFAAuthentication().Bindings()
	provenance.Method = "security-key"
	factor, err := session.NewMFAAuthentication(provenance)
	if err != nil {
		t.Fatal("public session security-key prerequisite unavailable", err)
	}
	var record session.Session
	if csrf {
		record, err = session.NewSessionWithPasswordMFAAndCSRF(spec, factor, original.CSRFState())
	} else {
		record, err = session.NewSessionWithPasswordMFA(spec, factor)
	}
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestSecurityKeyMFARecordUsesDedicatedSchemaAndPreservesOriginalScope(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		record := securityKeyRecordFixture(t, csrf)
		wire, expires, err := encodeRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		var header struct{ Schema uint32 }
		if err = json.Unmarshal(wire, &header); err != nil {
			t.Fatal(err)
		}
		expected := uint32(23)
		if csrf {
			expected++
		}
		if header.Schema != expected {
			t.Fatalf("security-key reused another method's schema: got %d want %d", header.Schema, expected)
		}
		decoded, err := decodeRecord(wire)
		if err != nil {
			t.Fatal("canonical security-key record did not reconstruct", err)
		}
		again, deadline, err := encodeRecord(decoded)
		if err != nil || deadline != expires || !bytes.Equal(wire, again) {
			t.Fatal("security-key codec changed primary/factor/child/remember/CSRF provenance", err)
		}
	}
}

func TestSecurityKeyMFARecordCannotAliasTOTPOrOtherMethodSchema(t *testing.T) {
	record := securityKeyRecordFixture(t, true)
	wire, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err = json.Unmarshal(wire, &stored); err != nil || stored == nil {
		t.Fatal("decode stored record", err)
	}
	for _, schema := range []uint32{12, 16, 20, 22, 23} {
		stored["Schema"] = strconv.AppendUint(nil, uint64(schema), 10)
		mixed, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decodeRecord(mixed); err == nil {
			t.Fatalf("security-key provenance accepted another schema %d", schema)
		}
	}
	stored["Schema"] = []byte("24")
	var metadata map[string]json.RawMessage
	if err = json.Unmarshal(stored["MFA"], &metadata); err != nil || metadata == nil {
		t.Fatal("decode stored MFA metadata", err)
	}
	for _, method := range []string{"totp", "otp", "recovery-code", "passkey", "unknown"} {
		metadata["Method"] = []byte(strconv.Quote(method))
		stored["MFA"], err = json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		mixed, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decodeRecord(mixed); err == nil {
			t.Fatalf("security-key schema accepted different method %q", method)
		}
	}
}
