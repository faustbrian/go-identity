package mfa_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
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

func TestSecurityKeyAssertOptionsInputPreservesContinuationCustody(t *testing.T) {
	base := securityKeyAssertionRequest(t)
	key, err := identity.NewIdempotencyKey([]byte("security-key-assert-options"))
	if err != nil {
		t.Fatal(err)
	}
	base.Caller.Request.Action = "identity.mfa.security-key-assert-options"
	r := mfa.SecurityKeyAssertOptionsRequest{
		TenantID: base.TenantID, IdempotencyKey: key, ContinuationID: base.ContinuationID,
		Proof: base.Proof, PreAuthID: base.PreAuthID, Cookie: base.Cookie, Caller: base.Caller,
		Origin: base.Origin, Callback: base.Callback, Network: base.Network,
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*mfa.SecurityKeyAssertOptionsRequest){
		"foreign tenant": func(r *mfa.SecurityKeyAssertOptionsRequest) { r.TenantID = "other" },
		"missing key":    func(r *mfa.SecurityKeyAssertOptionsRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"missing child":  func(r *mfa.SecurityKeyAssertOptionsRequest) { r.ContinuationID = "" },
		"wrong operation": func(r *mfa.SecurityKeyAssertOptionsRequest) {
			r.Caller.Request.Action = "identity.mfa.security-key-assert-verify"
		},
		"fragment":           func(r *mfa.SecurityKeyAssertOptionsRequest) { r.Origin += "#" },
		"missing preauth":    func(r *mfa.SecurityKeyAssertOptionsRequest) { r.PreAuthID = "" },
		"missing cookie":     func(r *mfa.SecurityKeyAssertOptionsRequest) { r.Cookie = bearerauth.BearerCredential{} },
		"unparsable network": func(r *mfa.SecurityKeyAssertOptionsRequest) { r.Network = "not-an-ip" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			mutate(&changed)
			if changed.Validate() == nil {
				t.Fatal("foreign or unbounded security-key options request accepted")
			}
		})
	}
	if got := fmt.Sprintf("%#v", r); got != "mfa.SecurityKeyAssertOptionsRequest(redacted)" {
		t.Fatalf("borrowed options input exposed: %s", got)
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("borrowed options input serialized")
	}
	if _, err := r.MarshalText(); err == nil {
		t.Fatal("borrowed options input text-serialized")
	}
}

func TestSecurityKeyAssertVerifyResultRedactsDelivery(t *testing.T) {
	result := mfa.SecurityKeyAssertVerifyResult{Outcome: identity.CommitOutcomeCommitted}
	if _, err := json.Marshal(result); err == nil {
		t.Fatal("verify result serialized")
	}
	if _, err := result.MarshalText(); err == nil {
		t.Fatal("verify result text-encoded")
	}
	if got := fmt.Sprint(result); got != "mfa.SecurityKeyAssertVerifyResult(redacted)" {
		t.Fatal("verify result formatted", got)
	}
}
