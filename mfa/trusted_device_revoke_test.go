package mfa_test

import (
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func trustedDeviceRevokeRequest(t *testing.T) mfa.TrustedDeviceRevokeRequest {
	t.Helper()
	r := regenerationRequest()
	r.FactorProof.Purpose = "identity.mfa.trusted-device-revoke"
	r.Caller.Request.Action = "identity.mfa.trusted-device-revoke"
	csrf, err := session.ParseCSRFToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	return mfa.TrustedDeviceRevokeRequest{
		TenantID: r.TenantID, CommandID: r.CommandID, DeviceID: "AAAAAAAAAAAAAAAAAAAABA",
		FactorProof: r.FactorProof, Session: r.Session, CSRFToken: csrf,
		Caller: r.Caller, Origin: r.Origin, Network: r.Network,
	}
}

func TestTrustedDeviceRevokeRetainsExactOneOrDeclaredAllSelfScope(t *testing.T) {
	r := trustedDeviceRevokeRequest(t)
	for _, device := range []mfa.TrustedDeviceID{r.DeviceID, ""} {
		selected := r
		selected.DeviceID = device
		if err := selected.Validate(); err != nil {
			t.Fatal("well-formed same-tenant self revocation rejected", err)
		}
		if selected.CommandID != r.CommandID || selected.DeviceID != device || selected.FactorProof != r.FactorProof {
			t.Fatal("validation substituted the original command, target or factor proof")
		}
	}
	for _, method := range []string{"totp", "otp", "security-key"} {
		selected := r
		selected.FactorProof.Method = method
		if err := selected.Validate(); err != nil {
			t.Fatal("structurally eligible active-factor proof rejected", err)
		}
	}
}

func TestTrustedDeviceRevokeRejectsMissingCustodyAndSubstitutedAuthority(t *testing.T) {
	r := trustedDeviceRevokeRequest(t)
	for _, test := range []struct {
		name   string
		change func(*mfa.TrustedDeviceRevokeRequest)
	}{
		{"missing tenant", func(r *mfa.TrustedDeviceRevokeRequest) { r.TenantID = "" }},
		{"foreign tenant", func(r *mfa.TrustedDeviceRevokeRequest) { r.TenantID = "tenant-b" }},
		{"missing stable command", func(r *mfa.TrustedDeviceRevokeRequest) { r.CommandID = "" }},
		{"malformed command", func(r *mfa.TrustedDeviceRevokeRequest) { r.CommandID = "malformed" }},
		{"proof as command", func(r *mfa.TrustedDeviceRevokeRequest) { r.CommandID = identity.CommandID(r.FactorProof.ID) }},
		{"malformed device", func(r *mfa.TrustedDeviceRevokeRequest) { r.DeviceID = "malformed" }},
		{"missing proof", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof = auth.Proof{} }},
		{"malformed proof identity", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.ID = "malformed" }},
		{"login proof", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Purpose = "identity.mfa.complete" }},
		{"disable proof", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Purpose = "identity.mfa.disable" }},
		{"factor update proof", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Purpose = "identity.mfa.factor-update" }},
		{"regeneration proof", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Purpose = "identity.mfa.recovery-regenerate" }},
		{"purpose suffix", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Purpose += ".extra" }},
		{"recovery code", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Method = "recovery-code" }},
		{"password", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Method = "password" }},
		{"single factor", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Assurance = auth.AssuranceSingleFactor }},
		{"foreign proof subject", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Subject = "user-b" }},
		{"foreign proof tenant", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.Tenant = "tenant-b" }},
		{"invalid original lifetime", func(r *mfa.TrustedDeviceRevokeRequest) { r.FactorProof.ExpiresAt = r.FactorProof.IssuedAt }},
		{"missing session", func(r *mfa.TrustedDeviceRevokeRequest) { r.Session = bearerauth.BearerCredential{} }},
		{"malformed session", func(r *mfa.TrustedDeviceRevokeRequest) { r.Session = bearerauth.NewBearerCredential("malformed") }},
		{"missing csrf", func(r *mfa.TrustedDeviceRevokeRequest) { r.CSRFToken = session.CSRFToken{} }},
		{"missing caller", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller = authorization.DecisionContext{} }},
		{"missing policy revision", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller.PolicyRevision = 0 }},
		{"foreign caller tenant", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller.Request.Tenant = "tenant-b" }},
		{"non-user caller", func(r *mfa.TrustedDeviceRevokeRequest) {
			r.Caller.Request.Subject.Kind = authorization.SubjectServiceAccount
		}},
		{"foreign caller subject", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller.Request.Subject.ID = "user-b" }},
		{"foreign resource", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller.Request.Resource.ID = "user-b" }},
		{"device as resource", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller.Request.Resource.Type = "identity.trusted-device" }},
		{"foreign action", func(r *mfa.TrustedDeviceRevokeRequest) { r.Caller.Request.Action = "identity.mfa.disable" }},
		{"missing origin", func(r *mfa.TrustedDeviceRevokeRequest) { r.Origin = "" }},
		{"insecure origin", func(r *mfa.TrustedDeviceRevokeRequest) { r.Origin = "http://app.example" }},
		{"origin path", func(r *mfa.TrustedDeviceRevokeRequest) { r.Origin += "/path" }},
		{"origin empty fragment", func(r *mfa.TrustedDeviceRevokeRequest) { r.Origin += "#" }},
		{"origin userinfo", func(r *mfa.TrustedDeviceRevokeRequest) { r.Origin = "https://user@app.example" }},
		{"origin query", func(r *mfa.TrustedDeviceRevokeRequest) { r.Origin += "?" }},
		{"missing network", func(r *mfa.TrustedDeviceRevokeRequest) { r.Network = "" }},
		{"invalid network", func(r *mfa.TrustedDeviceRevokeRequest) { r.Network = "not-an-ip" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := r
			bad.Caller = r.Caller.Clone()
			test.change(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("missing custody or substituted revocation authority admitted")
			}
		})
	}
}

func TestTrustedDeviceRevokeRequestRedactsBorrowedCustody(t *testing.T) {
	r := trustedDeviceRevokeRequest(t)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		out := fmt.Sprintf(verb, r)
		if !strings.Contains(out, "redacted") || strings.Contains(out, string(r.DeviceID)) || strings.Contains(out, string(r.CommandID)) || strings.Contains(out, "user-a") {
			t.Fatal("revocation diagnostics traversed borrowed custody")
		}
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("revocation request implicitly exported borrowed custody")
	}
	if _, err := any(r).(encoding.TextMarshaler).MarshalText(); err == nil {
		t.Fatal("revocation request implicitly exported text custody")
	}
	if value := any(r).(slog.LogValuer).LogValue(); !strings.Contains(value.String(), "redacted") {
		t.Fatal("structured diagnostics traversed revocation custody")
	}
}

func TestTrustedDeviceRevokeStepUpAdmitsOnlyExactPurposeAndPreservesExistingPurposes(t *testing.T) {
	for _, purpose := range []auth.Purpose{"identity.mfa.trusted-device-revoke", "identity.mfa.recovery-regenerate", "identity.mfa.factor-update", "identity.mfa.disable", "identity.email.change-request"} {
		r := authenticatedTOTPRequest(t)
		r.StepUp.Purpose = purpose
		if err := r.Validate(); err != nil {
			t.Fatalf("exact active-factor purpose %s rejected: %v", purpose, err)
		}
	}
	for _, purpose := range []auth.Purpose{"", "identity.mfa.trusted-device-revoke.extra", "identity.mfa.trusted-device-use", "identity.mfa.enable", "identity.admin.mfa-reset"} {
		r := authenticatedTOTPRequest(t)
		r.StepUp.Purpose = purpose
		if r.Validate() == nil {
			t.Fatalf("unselected active-factor purpose admitted: %s", purpose)
		}
	}
	r := authenticatedTOTPRequest(t)
	if r.StepUp.Purpose != "identity.mfa.recovery-regenerate" || r.Validate() != nil {
		t.Fatal("existing recovery-regeneration step-up contract changed")
	}
}

func trustedDevicePropagation(t *testing.T, command identity.CommandID, outcome identity.CommitOutcome) session.RevocationResult {
	t.Helper()
	spec := session.RevocationResultSpec{CommandID: command, Outcome: outcome}
	switch outcome {
	case identity.CommitOutcomeCommitted:
		spec.Status, spec.AuthorityVersion = identity.RevocationCompleted, 7
	case identity.CommitOutcomeUnknown:
		spec.Status = identity.RevocationUnknown
	}
	result, err := session.NewRevocationResult(spec)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestTrustedDeviceRevokeResultRequiresExactTypedOutcomeAndOriginalCommand(t *testing.T) {
	command := identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ")
	for _, count := range []uint32{1, 100} {
		propagation := trustedDevicePropagation(t, command, identity.CommitOutcomeCommitted)
		r := mfa.TrustedDeviceRevokeResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted,
			Revocation: mfa.TrustedDeviceRevocationResult{Outcome: identity.CommitOutcomeCommitted, RevokedCount: count, Propagation: propagation}}
		if err := r.Validate(); err != nil {
			t.Fatal("bounded known committed revocation rejected", err)
		}
		for _, test := range []struct {
			name   string
			change func(*mfa.TrustedDeviceRevokeResult)
		}{
			{"missing original command", func(r *mfa.TrustedDeviceRevokeResult) { r.CommandID = "" }},
			{"malformed command", func(r *mfa.TrustedDeviceRevokeResult) { r.CommandID = "malformed" }},
			{"different command", func(r *mfa.TrustedDeviceRevokeResult) { r.CommandID = "AAAAAAAAAAAAAAAAAAAABQ" }},
			{"invalid outer outcome", func(r *mfa.TrustedDeviceRevokeResult) { r.Outcome = identity.CommitOutcomeInvalid }},
			{"unknown outer outcome", func(r *mfa.TrustedDeviceRevokeResult) { r.Outcome = identity.CommitOutcome(255) }},
			{"contradictory outer outcome", func(r *mfa.TrustedDeviceRevokeResult) { r.Outcome = identity.CommitOutcomeUnknown }},
			{"invalid revocation outcome", func(r *mfa.TrustedDeviceRevokeResult) { r.Revocation.Outcome = identity.CommitOutcomeInvalid }},
			{"guessed zero committed count", func(r *mfa.TrustedDeviceRevokeResult) { r.Revocation.RevokedCount = 0 }},
			{"unbounded committed count", func(r *mfa.TrustedDeviceRevokeResult) { r.Revocation.RevokedCount = 101 }},
			{"missing typed propagation", func(r *mfa.TrustedDeviceRevokeResult) { r.Revocation.Propagation = session.RevocationResult{} }},
			{"contradictory propagation outcome", func(r *mfa.TrustedDeviceRevokeResult) {
				r.Revocation.Propagation = trustedDevicePropagation(t, command, identity.CommitOutcomeUnknown)
			}},
		} {
			t.Run(test.name, func(t *testing.T) {
				bad := r
				test.change(&bad)
				if bad.Validate() == nil {
					t.Fatal("contradictory or unbounded revocation result admitted")
				}
			})
		}
	}
	if (mfa.TrustedDeviceRevokeResult{}).Validate() == nil || (mfa.TrustedDeviceRevocationResult{}).Validate() == nil {
		t.Fatal("zero revocation result fabricated a durable outcome")
	}
}

func TestTrustedDeviceRevokeResultWithholdsCountWithoutKnownCommit(t *testing.T) {
	command := identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ")
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		propagation := trustedDevicePropagation(t, command, outcome)
		r := mfa.TrustedDeviceRevokeResult{CommandID: command, Outcome: outcome,
			Revocation: mfa.TrustedDeviceRevocationResult{Outcome: outcome, Propagation: propagation}}
		if err := r.Validate(); err != nil {
			t.Fatal("classified outcome without fabricated mutation count rejected", err)
		}
		r.Revocation.RevokedCount = 1
		if r.Validate() == nil {
			t.Fatal("uncommitted or ambiguous result fabricated a revoked count")
		}
	}
}
