package mfa_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func securityKeyStepUpRequests(t *testing.T) (mfa.SecurityKeyStepUpOptionsRequest, mfa.SecurityKeyStepUpVerifyRequest) {
	t.Helper()
	original := enrollmentConfirmationFixture(t)
	key, err := identity.NewIdempotencyKey([]byte("security-key-step-up-options"))
	if err != nil {
		t.Fatal(err)
	}
	options := mfa.SecurityKeyStepUpOptionsRequest{TenantID: original.TenantID, IdempotencyKey: key, Session: original.Enrollment.Session, CSRFToken: original.Enrollment.CSRFToken, Purpose: "identity.organization.archive", OrganizationID: "organization-a", Caller: original.Caller.Clone(), Origin: original.Origin, Network: original.Network}
	options.Caller.Request.Action = "identity.mfa.security-key-step-up-options"
	verify := mfa.SecurityKeyStepUpVerifyRequest{TenantID: original.TenantID, CommandID: "AAAAAAAAAAAAAAAAAAAAAw", OptionsCommandID: "AAAAAAAAAAAAAAAAAAAABA", Response: []byte(`{"id":"x"}`), Session: original.Enrollment.Session, CSRFToken: original.Enrollment.CSRFToken, Purpose: "identity.organization.archive", OrganizationID: "organization-a", Caller: original.Caller.Clone(), Origin: original.Origin, Network: original.Network}
	verify.Caller.Request.Action = "identity.mfa.security-key-step-up-verify"
	return options, verify
}

// TestSecurityKeyStepUpAdmitsOnlyOrganizationOwnerActions admits each of the
// four organization owner actions and refuses every other purpose.
func TestSecurityKeyStepUpAdmitsOnlyOrganizationOwnerActions(t *testing.T) {
	for _, purpose := range []string{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		options, verify := securityKeyStepUpRequests(t)
		options.Purpose, verify.Purpose = auth.Purpose(purpose), auth.Purpose(purpose)
		if options.Validate() != nil || verify.Validate() != nil {
			t.Fatal("an organization owner action was refused", purpose)
		}
	}
	for _, purpose := range []string{"", "identity.mfa.factor-update", "identity.mfa.disable", "identity.organization.update", "identity.email.change-request"} {
		options, verify := securityKeyStepUpRequests(t)
		options.Purpose, verify.Purpose = auth.Purpose(purpose), auth.Purpose(purpose)
		if options.Validate() == nil || verify.Validate() == nil {
			t.Fatal("a foreign security-key step-up purpose was admitted", purpose)
		}
	}
}

// TestSecurityKeyStepUpRequestsRefuseEachInvalidField refuses each bound of
// the options and verify requests with the typed invalid-input error.
func TestSecurityKeyStepUpRequestsRefuseEachInvalidField(t *testing.T) {
	for name, change := range map[string]func(*mfa.SecurityKeyStepUpOptionsRequest){
		"no idempotency key":      func(r *mfa.SecurityKeyStepUpOptionsRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"no organization":         func(r *mfa.SecurityKeyStepUpOptionsRequest) { r.OrganizationID = "" },
		"organization too long":   func(r *mfa.SecurityKeyStepUpOptionsRequest) { r.OrganizationID = strings.Repeat("o", 129) },
		"organization with space": func(r *mfa.SecurityKeyStepUpOptionsRequest) { r.OrganizationID = "organization a" },
		"no synchronizer":         func(r *mfa.SecurityKeyStepUpOptionsRequest) { r.CSRFToken = session.CSRFToken{} },
		"verify action as options": func(r *mfa.SecurityKeyStepUpOptionsRequest) {
			r.Caller.Request.Action = "identity.mfa.security-key-step-up-verify"
		},
	} {
		options, _ := securityKeyStepUpRequests(t)
		change(&options)
		var invalid identity.InvalidInputError
		if err := options.Validate(); !errors.As(err, &invalid) || invalid.Field != "mfa_security_key_step_up_options" {
			t.Fatal("an invalid options request was admitted", name, err)
		}
	}
	for name, change := range map[string]func(*mfa.SecurityKeyStepUpVerifyRequest){
		"malformed command":      func(r *mfa.SecurityKeyStepUpVerifyRequest) { r.CommandID = "short" },
		"malformed options":      func(r *mfa.SecurityKeyStepUpVerifyRequest) { r.OptionsCommandID = "short" },
		"options equals command": func(r *mfa.SecurityKeyStepUpVerifyRequest) { r.OptionsCommandID = r.CommandID },
		"empty response":         func(r *mfa.SecurityKeyStepUpVerifyRequest) { r.Response = nil },
		"response over 128KiB":   func(r *mfa.SecurityKeyStepUpVerifyRequest) { r.Response = make([]byte, 128<<10+1) },
		"no organization":        func(r *mfa.SecurityKeyStepUpVerifyRequest) { r.OrganizationID = "" },
		"options action as verify": func(r *mfa.SecurityKeyStepUpVerifyRequest) {
			r.Caller.Request.Action = "identity.mfa.security-key-step-up-options"
		},
	} {
		_, verify := securityKeyStepUpRequests(t)
		change(&verify)
		var invalid identity.InvalidInputError
		if err := verify.Validate(); !errors.As(err, &invalid) || invalid.Field != "mfa_security_key_step_up_verify" {
			t.Fatal("an invalid verify request was admitted", name, err)
		}
	}
}

// TestSecurityKeyStepUpValuesNeverDisclose prints only redaction markers and
// refuses JSON and text encoding.
func TestSecurityKeyStepUpValuesNeverDisclose(t *testing.T) {
	options, verify := securityKeyStepUpRequests(t)
	type redacted interface {
		json.Marshaler
		MarshalText() ([]byte, error)
		LogValue() slog.Value
	}
	for marker, value := range map[string]redacted{
		"mfa.SecurityKeyStepUpOptionsRequest(redacted)": options,
		"mfa.SecurityKeyStepUpVerifyRequest(redacted)":  verify,
		"mfa.SecurityKeyStepUpVerifyResult(redacted)":   mfa.SecurityKeyStepUpVerifyResult{},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, value); got != marker {
				t.Fatalf("%s printed %q under %s", marker, got, verb)
			}
		}
		if value.LogValue().String() != marker {
			t.Fatal("a log value disclosed", marker)
		}
		if out, err := value.MarshalJSON(); out != nil || !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("JSON encoding disclosed", marker, err)
		}
		if out, err := value.MarshalText(); out != nil || !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("text encoding disclosed", marker, err)
		}
	}
}

// TestSecurityKeyStepUpBindsExactlyThePurposesRecord admits factor management
// bound to one factor and no organization, and owner actions bound to one
// organization and no factor; any other pairing is refused.
func TestSecurityKeyStepUpBindsExactlyThePurposesRecord(t *testing.T) {
	const factor = mfa.FactorID("AAAAAAAAAAAAAAAAAAAABQ")
	for name, row := range map[string]struct {
		purpose      auth.Purpose
		organization string
		factor       mfa.FactorID
		admit        bool
	}{
		"factor update on a factor":            {mfa.SecurityKeyFactorUpdatePurpose, "", factor, true},
		"factor update on an organization":     {mfa.SecurityKeyFactorUpdatePurpose, "organization-a", "", false},
		"factor update on both":                {mfa.SecurityKeyFactorUpdatePurpose, "organization-a", factor, false},
		"factor update on a malformed factor":  {mfa.SecurityKeyFactorUpdatePurpose, "", "short", false},
		"factor update on nothing":             {mfa.SecurityKeyFactorUpdatePurpose, "", "", false},
		"owner action on a factor":             {"identity.organization.archive", "", factor, false},
		"owner action on both":                 {"identity.organization.archive", "organization-a", factor, false},
		"owner action on an organization":      {"identity.organization.archive", "organization-a", "", true},
		"disable on a factor":                  {mfa.SecurityKeyDisablePurpose, "", factor, true},
		"disable on an organization":           {mfa.SecurityKeyDisablePurpose, "organization-a", "", false},
		"disable on both":                      {mfa.SecurityKeyDisablePurpose, "organization-a", factor, false},
		"disable on nothing":                   {mfa.SecurityKeyDisablePurpose, "", "", false},
		"other management purpose on a factor": {"identity.mfa.recovery-regenerate", "", factor, false},
	} {
		options, verify := securityKeyStepUpRequests(t)
		options.Purpose, options.OrganizationID, options.FactorID = row.purpose, row.organization, row.factor
		verify.Purpose, verify.OrganizationID, verify.FactorID = row.purpose, row.organization, row.factor
		if (options.Validate() == nil) != row.admit || (verify.Validate() == nil) != row.admit {
			t.Fatal("the step-up record binding admission is wrong", name, row.admit)
		}
	}
}
