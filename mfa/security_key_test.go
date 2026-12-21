package mfa_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/mfa"
)

func securityKeyAssertionRequest(t *testing.T) mfa.SecurityKeyAssertVerifyRequest {
	t.Helper()
	base := totpRequestFixture(t)
	base.Caller.Request.Action = "identity.mfa.security-key-assert-verify"
	return mfa.SecurityKeyAssertVerifyRequest{
		TenantID: base.TenantID, CommandID: base.CommandID,
		ContinuationID: mfa.ContinuationID(base.ChallengeID),
		CeremonyID:     "AwMDAwMDAwMDAwMDAwMDAw", ExpectedVersion: 1,
		Response: []byte(`{"id":"test-credential"}`), Proof: base.Proof,
		PreAuthID: base.PreAuthID, Cookie: base.Cookie, Caller: base.Caller,
		Origin: base.Origin, Callback: base.Callback, Network: base.Network,
	}
}

func TestSecurityKeyAssertionInputPreservesContinuationCustody(t *testing.T) {
	r := securityKeyAssertionRequest(t)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*mfa.SecurityKeyAssertVerifyRequest){
		"foreign tenant":       func(r *mfa.SecurityKeyAssertVerifyRequest) { r.TenantID = "other" },
		"foreign continuation": func(r *mfa.SecurityKeyAssertVerifyRequest) { r.ContinuationID = "AgICAgICAgICAgICAgICAg" },
		"missing ceremony":     func(r *mfa.SecurityKeyAssertVerifyRequest) { r.CeremonyID = "" },
		"same command":         func(r *mfa.SecurityKeyAssertVerifyRequest) { r.CeremonyID = string(r.CommandID) },
		"same continuation":    func(r *mfa.SecurityKeyAssertVerifyRequest) { r.CeremonyID = string(r.ContinuationID) },
		"unversioned ceremony": func(r *mfa.SecurityKeyAssertVerifyRequest) { r.ExpectedVersion = 0 },
		"oversized response":   func(r *mfa.SecurityKeyAssertVerifyRequest) { r.Response = make([]byte, 128<<10+1) },
		"missing response":     func(r *mfa.SecurityKeyAssertVerifyRequest) { r.Response = nil },
		"wrong operation": func(r *mfa.SecurityKeyAssertVerifyRequest) {
			r.Caller.Request.Action = "identity.passkey.signin-verify"
		},
		"fragment": func(r *mfa.SecurityKeyAssertVerifyRequest) { r.Origin += "#" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			mutate(&changed)
			if changed.Validate() == nil {
				t.Fatal("foreign or unbounded security-key request accepted")
			}
		})
	}
	if got := fmt.Sprintf("%#v", r); got != "mfa.SecurityKeyAssertVerifyRequest(redacted)" {
		t.Fatalf("borrowed assertion input exposed: %s", got)
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("borrowed assertion input serialized")
	}
	if strings.Contains(fmt.Sprint(r), "test-credential") {
		t.Fatal("raw browser assertion exposed")
	}
}
