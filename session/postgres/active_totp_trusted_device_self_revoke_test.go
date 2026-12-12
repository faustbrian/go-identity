package postgres

import (
	"bytes"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func trustedDeviceSelfRevokePrimaryFixture(t *testing.T) (*passwordActiveTOTPPrimary, identity.CommandBinding) {
	t.Helper()
	original, profile, binding, csrf := trustedDeviceSessionLogoutFixture(t)
	spec, _ := original.Bindings()
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(lookup, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewSessionWithTrustedDeviceAndCSRF(spec, original.TrustedDeviceAuthentication(), original.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := NewPasswordMFAActionSessionGuard(Config{Schema: "session_store", MaximumDuration: time.Second}, profile)
	if err != nil {
		t.Fatal(err)
	}
	guard.trustedDeviceSelfRevoke = true
	config := PasswordActiveTOTPPrimaryConfig{
		Session:  SessionServiceConfig{Repository: guard.config, Profile: profile, Validation: session.ServiceConfig{LookupKeys: []session.DigestKey{lookup}}},
		CSRFKeys: []session.CSRFKey{csrf.key}, TrustedDeviceSelfRevoke: true,
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = "identity.mfa.totp-verify", "mfa-totp-step-up", 1
	binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg"
	request := activeSessionRequest{TenantID: spec.TenantID, UserID: spec.UserID, CommandID: binding.CommandID, OperationID: binding.OperationID, Session: auth.NewBearerCredential(wire), CSRFToken: csrf.token, StepUpPurpose: "identity.mfa.trusted-device-revoke"}
	return &passwordActiveTOTPPrimary{source: &PasswordActiveTOTPPrimarySource{guard: guard, config: config}, request: request, original: original, until: spec.LastActivityAt.Add(20 * time.Second)}, binding
}

func TestTrustedDeviceSelfRevokePrimaryPreservesOriginalCustody(t *testing.T) {
	primary, binding := trustedDeviceSelfRevokePrimaryFixture(t)
	command, err := primary.Command(binding, nil)
	if err != nil {
		t.Fatal("selected remembered session cannot request a fresh TOTP proof", err)
	}
	input, err := primary.keys()
	if err != nil || primary.source.guard.originalInput(input) != nil {
		t.Fatal("exact command lost original cookie and synchronizer custody", err)
	}
	admission, err := primary.source.guard.admission(primary.original, binding)
	if err != nil {
		t.Fatal("selected remembered session cannot enter exact native TOTP step-up", err)
	}
	device, _ := primary.original.TrustedDeviceAuthentication().Bindings()
	spec, _ := primary.original.Bindings()
	if admission.trustedDevice == nil || *admission.trustedDevice != device || admission.factor != nil || admission.credential == nil || admission.credential.Credential.ID != identity.CredentialID(spec.Authentication.CredentialID) || admission.credential.Credential.Version != spec.Authentication.CredentialVersion {
		t.Fatal("native admission replaced original password or device-factor provenance")
	}
	if primary.original.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("historical device check became fresh MFA")
	}
	wire, err := primary.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := primary.source.restoreCurrent(t.Context(), primary.request, wire)
	if err != nil {
		t.Fatal("authenticated original snapshot cannot restore", err)
	}
	got, err := restored.Original()
	wantRecord, _, _ := encodeRecord(primary.original)
	gotRecord, _, _ := encodeRecord(got)
	if err != nil || !bytes.Equal(wantRecord, gotRecord) {
		t.Fatal("restore changed original trusted-device authentication", err)
	}
	deadline, err := restored.Deadline()
	if err != nil || !deadline.Equal(primary.until) {
		t.Fatal("restore renewed original observation", err)
	}
	input.Command = command
	if err := primary.source.guard.Check(t.Context(), kernel.Work{}, nil, input); err == nil {
		t.Fatal("stored device history supplied authority without native Work or fresh TOTP")
	}
}

func TestTrustedDeviceSelfRevokePrimaryKeepsOtherMFAActionsUnselected(t *testing.T) {
	for _, test := range []struct {
		name, operation, schema, purpose string
		selected                         bool
		want                             bool
	}{
		{"selected fresh revoke proof", "identity.mfa.totp-verify", "mfa-totp-step-up", "identity.mfa.trusted-device-revoke", true, true},
		{"selected self revoke", "identity.mfa.trusted-device-revoke", "mfa-trusted-device-revoke", "", true, true},
		{"default fresh revoke proof", "identity.mfa.totp-verify", "mfa-totp-step-up", "identity.mfa.trusted-device-revoke", false, false},
		{"default self revoke", "identity.mfa.trusted-device-revoke", "mfa-trusted-device-revoke", "", false, false},
		{"recovery regeneration", "identity.mfa.recovery-regenerate", "mfa-recovery-regenerate", "", true, false},
		{"factor update", "identity.mfa.factor-update", "mfa-factor-update", "", true, false},
		{"disable", "identity.mfa.disable", "mfa-disable", "", true, false},
		{"email change proof", "identity.mfa.totp-verify", "mfa-totp-step-up", "identity.email.change-request", true, false},
		{"enrollment confirmation", "identity.mfa.totp-verify", "mfa-totp-enrollment-confirm", "", true, false},
		{"OTP proof", "identity.mfa.otp-verify", "mfa-otp-step-up", "identity.mfa.trusted-device-revoke", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			primary, binding := trustedDeviceSelfRevokePrimaryFixture(t)
			primary.source.config.TrustedDeviceSelfRevoke = test.selected
			primary.source.guard.trustedDeviceSelfRevoke = test.selected
			primary.request.OperationID, primary.request.StepUpPurpose = test.operation, test.purpose
			binding.OperationID, binding.SchemaID = test.operation, test.schema
			_, err := primary.Command(binding, nil)
			if (err == nil) != test.want {
				t.Fatalf("remembered-session action permitted = %t, want %t", err == nil, test.want)
			}
			wire, err := primary.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			_, err = primary.source.restoreCurrent(t.Context(), primary.request, wire)
			if (err == nil) != test.want {
				t.Fatalf("remembered-session restore permitted = %t, want %t", err == nil, test.want)
			}
			_, err = primary.source.guard.admission(primary.original, binding)
			wantAdmission := test.want || test.selected && test.schema == "mfa-totp-step-up"
			if (err == nil) != wantAdmission {
				t.Fatalf("native original-provenance mapping permitted = %t, want %t", err == nil, wantAdmission)
			}
		})
	}
}

func TestTrustedDeviceSelfRevokeNativeCustodyRequiresRetainedStepUpPurpose(t *testing.T) {
	primary, binding := trustedDeviceSelfRevokePrimaryFixture(t)
	command, err := primary.Command(binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	input, err := primary.keys()
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	fields := make([]identity.FeatureField, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if field.Name != "mfa.step-up-purpose" {
			fields = append(fields, field)
		}
	}
	spec.Fields = fields
	bearer, _ := command.SessionToken()
	input.Command, err = identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.source.guard.originalInput(input); err == nil {
		t.Fatal("remembered-session custody entered native step-up without the exact retained purpose")
	}
}
