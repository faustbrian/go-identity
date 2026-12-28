package mfa

import (
	"bytes"
	"encoding/json"
	"testing"
)

// A continuation without an OAuth origin keeps its historical scope bytes:
// the absent credential binding adds no field.
func TestContinuationWithoutOAuthOriginOmitsTheCredentialBinding(t *testing.T) {
	type scopeWire ContinuationSpec
	wire, err := json.Marshal(scopeWire(ContinuationSpec{ID: "AQEBAQEBAQEBAQEBAQEBAQ"}))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte("OAuthCredential")) {
		t.Fatal("an absent OAuth credential binding changed the scope encoding", string(wire))
	}
	// The same holds for an OAuth origin stored before the binding existed.
	wire, err = json.Marshal(scopeWire(ContinuationSpec{ID: "AQEBAQEBAQEBAQEBAQEBAQ", OAuthCommandID: "AgICAgICAgICAgICAgICAg"}))
	if err != nil || bytes.Contains(wire, []byte("OAuthCredential")) {
		t.Fatal("a legacy OAuth origin's scope encoding changed", string(wire), err)
	}
	wire, err = json.Marshal(scopeWire(ContinuationSpec{OAuthCredential: OAuthCredentialBinding{CredentialVersion: 1}}))
	if err != nil || !bytes.Contains(wire, []byte(`"OAuthCredential":{`)) {
		t.Fatal("a present OAuth credential binding is not encoded", string(wire), err)
	}
}
