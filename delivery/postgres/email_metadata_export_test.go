package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func emailMetadataTemplates() []delivery.Template {
	return []delivery.Template{
		{ID: "notice", Version: 1, Channel: delivery.ChannelEmail, Locale: "en"},
		{ID: "notice", Version: 1, Channel: delivery.ChannelEmail, Locale: "fi"},
		{ID: "notice-sms", Version: 1, Channel: delivery.ChannelSMS, Locale: "en"},
	}
}

func nativeEmailMetadataReadFixture(t *testing.T, anonymous bool) (kernel.EmailDeliveryMetadataIntentRead, identity.TenantID, identity.UserID) {
	t.Helper()
	codec, b, payload := custodyFixture(t)
	b.Deployment = "deployment-a"
	b.Intent.EffectID = "0000000000000000000000000000000000000000000000000000000000000001"
	b.Command.OperationID = "identity.email.verification-send"
	b.Intent.Purpose = "identity.email.verification-request"
	if anonymous {
		b.Command.OperationID = "identity.password.signup"
		b.Command.UserID = ""
		b.Command.AnonymousFlowID = "original-flow"
		b.Intent.SubjectID = b.Command.AnonymousFlowID
	}
	bound, envelope, err := codec.seal(context.Background(), b, payload, "envelope-a")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(envelope.Ciphertext)
	aad, err := custodyContext(bound, true)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.DecodeString(string(bound.Command.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	committed := "committed"
	row := kernel.EmailDeliveryMetadataIntentRead{IntentID: bound.Intent.EffectID, CommandPurpose: bound.Command.OperationID, Purpose: bound.Intent.Purpose, SubjectID: bound.Intent.SubjectID, LocalState: "planned", CommandKey: key, BindingAAD: aad.AdditionalData(), EffectIndex: int32(bound.Intent.EffectIndex), StatusVersion: 1, CreatedAt: bound.Intent.ExpiresAt.Add(-time.Minute), ExpiresAt: bound.Intent.ExpiresAt, BirthCommand: bound.Command.CommandID, CommandState: &committed}
	user := identity.UserID("user-a")
	if !anonymous {
		user = bound.Command.UserID
	} else {
		native := string(user)
		accepted := false
		row.RegistrationUserID = &native
		row.RegistrationAcceptedOnly = &accepted
	}
	return row, bound.Command.TenantID, user
}

func TestEmailDeliveryMetadataReaderRejectsForeignAndLostRegistrationScope(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		row, tenant, user := nativeEmailMetadataReadFixture(t, anonymous)
		if _, err := validateEmailMetadataIntent("deployment-a", tenant, user, row); err != nil {
			t.Fatal("original native metadata scope unavailable", anonymous, err)
		}
		for _, kind := range []string{"tenant", "user", "purpose", "command", "correlation"} {
			changed := row
			targetTenant, targetUser := tenant, user
			switch kind {
			case "tenant":
				targetTenant = "foreign"
			case "user":
				targetUser = "foreign"
			case "purpose":
				changed.Purpose = "identity.password.reset"
			case "command":
				changed.CommandKey = make([]byte, 16)
			case "correlation":
				changed.RegistrationUserID = nil
				changed.BirthCommand = "AwMDAwMDAwMDAwMDAwMDAw"
			}
			if kind == "correlation" && !anonymous {
				continue
			}
			if _, err := validateEmailMetadataIntent("deployment-a", targetTenant, targetUser, changed); err == nil {
				t.Fatal("foreign or lost original delivery correlation accepted", anonymous, kind)
			}
		}
	}
}

func TestEmailDeliveryMetadataSourceRequiresOriginalExportWork(t *testing.T) {
	source, err := NewEmailDeliveryMetadataSource("deployment-a", emailMetadataTemplates())
	if err != nil {
		t.Fatal(err)
	}
	if out, err := source.CaptureEmailDeliveryMetadata(t.Context(), kernel.EmailDeliveryMetadataReadWork{}); err == nil || len(out.Intents) != 0 {
		t.Fatal("zero borrowed Work exposed metadata")
	}
}

func TestEmailDeliveryMetadataAttemptOutcomeRetainsRejectedStates(t *testing.T) {
	for _, state := range []delivery.DeliveryState{delivery.StateAttempting, delivery.StateTransientFailure} {
		if got, err := emailMetadataAttemptOutcome(int16(state)); got != "" || !errors.Is(err, delivery.ErrUnavailable) {
			t.Fatalf("state %v: got %q, %v; want unavailable", state, got, err)
		}
	}
	if got, err := emailMetadataAttemptOutcome(int16(delivery.StateDelivered)); err != nil || got != "delivered" {
		t.Fatalf("delivered state: got %q, %v", got, err)
	}
}

// A generic enqueue for the user exports whatever its caller-defined purpose;
// another user's never does.
func TestEmailDeliveryMetadataReaderScopesGenericEnqueues(t *testing.T) {
	row, tenant, user := nativeEmailMetadataReadFixture(t, false)
	codec, b, payload := custodyFixture(t)
	b.Deployment = "deployment-a"
	b.Intent.EffectID = row.IntentID
	b.Command.OperationID = EnqueueOperation().OperationID
	b.Intent.Purpose = "custom.security-notice"
	bound, envelope, err := codec.seal(context.Background(), b, payload, "envelope-a")
	if err != nil {
		t.Fatal(err)
	}
	clear(envelope.Ciphertext)
	aad, err := custodyContext(bound, true)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(bound.Command.CommandID))
	row.CommandPurpose, row.Purpose, row.CommandKey, row.BindingAAD, row.BirthCommand = bound.Command.OperationID, bound.Intent.Purpose, key, aad.AdditionalData(), bound.Command.CommandID
	row.SubjectID, row.EffectIndex, row.ExpiresAt = bound.Intent.SubjectID, int32(bound.Intent.EffectIndex), bound.Intent.ExpiresAt
	if _, err := validateEmailMetadataIntent("deployment-a", tenant, bound.Command.UserID, row); err != nil {
		t.Fatal("the user's generic enqueue was not exported", err)
	}
	if _, err := validateEmailMetadataIntent("deployment-a", tenant, "another-user", row); err == nil {
		t.Fatal("another user's generic enqueue was exported")
	}
	if user != bound.Command.UserID {
		t.Fatal("fixture users diverged")
	}
}

// Email templates export, SMS templates are excluded and an unknown version
// is unavailable, never silently omitted.
func TestEmailDeliveryMetadataClassifiesGenericChannelByTemplate(t *testing.T) {
	source, err := NewEmailDeliveryMetadataSource("deployment-a", emailMetadataTemplates())
	if err != nil {
		t.Fatal(err)
	}
	generic := func(id string, version uint32) payloadBinding {
		var b payloadBinding
		b.Command.OperationID = EnqueueOperation().OperationID
		b.Intent.TemplateID, b.Intent.TemplateVersion = id, version
		return b
	}
	if ok, err := source.sentByEmail(generic("notice", 1)); !ok || err != nil {
		t.Fatal("email template was not exported", err)
	}
	if ok, err := source.sentByEmail(generic("notice-sms", 1)); ok || err != nil {
		t.Fatal("SMS template was not excluded", err)
	}
	if ok, err := source.sentByEmail(generic("notice", 2)); ok || !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatal("unknown template version was not unavailable", err)
	}
	var native payloadBinding
	native.Command.OperationID = "identity.email.verification-send"
	if ok, err := source.sentByEmail(native); !ok || err != nil {
		t.Fatal("a native email owner's intent needs no template", err)
	}
	for name, templates := range map[string][]delivery.Template{
		"empty":    nil,
		"conflict": {{ID: "notice", Version: 1, Channel: delivery.ChannelEmail}, {ID: "notice", Version: 1, Channel: delivery.ChannelSMS}},
		"version":  {{ID: "notice", Version: 0, Channel: delivery.ChannelEmail}},
	} {
		if _, err := NewEmailDeliveryMetadataSource("deployment-a", templates); err == nil {
			t.Fatal(name, "template catalog accepted")
		}
	}
}

// A pre-auth reset binds only through the kernel's origin capability of the
// matching purpose; without it, or with another capability, it is refused.
func TestEmailDeliveryMetadataReaderBindsResetThroughItsCapability(t *testing.T) {
	row, tenant, user := nativeEmailMetadataReadFixture(t, true)
	codec, b, payload := custodyFixture(t)
	b.Deployment = "deployment-a"
	b.Intent.EffectID = row.IntentID
	b.Command.OperationID, b.Command.UserID, b.Command.AnonymousFlowID = "identity.password.reset-request", "", "reset-flow"
	b.Intent.Purpose, b.Intent.SubjectID = "identity.password.reset-request", "reset-flow"
	bound, envelope, err := codec.seal(context.Background(), b, payload, "envelope-a")
	if err != nil {
		t.Fatal(err)
	}
	clear(envelope.Ciphertext)
	aad, err := custodyContext(bound, true)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(bound.Command.CommandID))
	row.CommandPurpose, row.Purpose, row.CommandKey, row.BindingAAD = bound.Command.OperationID, bound.Intent.Purpose, key, aad.AdditionalData()
	row.SubjectID, row.EffectIndex, row.ExpiresAt = bound.Intent.SubjectID, int32(bound.Intent.EffectIndex), bound.Intent.ExpiresAt
	row.RegistrationUserID, row.RegistrationAcceptedOnly = nil, nil
	for capability, ok := range map[string]bool{"identity.password.reset-complete": true, "identity.magic-link.consume": false, "": false} {
		changed := row
		changed.OriginCapabilityPurpose = capability
		if _, err := validateEmailMetadataIntent("deployment-a", tenant, user, changed); (err == nil) != ok {
			t.Fatal("reset bound through capability", capability, "accepted:", err == nil)
		}
	}
}

// An admin MFA recovery email names the target user as subject, so it
// exports for that user and never for the administrator who issued it; its
// channel comes from the catalog. The current-address challenge exports too.
func TestEmailDeliveryMetadataReaderScopesAdminRecoveryAndCurrentAddress(t *testing.T) {
	for _, c := range []struct{ op, purpose string }{
		{"identity.admin.mfa-recovery-issue", "identity.admin.mfa-recovery-issue"},
		{"identity.email.change-request", "identity.email.current-address-confirmation"},
	} {
		row, tenant, _ := nativeEmailMetadataReadFixture(t, false)
		codec, b, payload := custodyFixture(t)
		b.Deployment = "deployment-a"
		b.Intent.EffectID = row.IntentID
		b.Command.OperationID, b.Intent.Purpose = c.op, c.purpose
		b.Command.ActorID = "administrator"
		bound, envelope, err := codec.seal(context.Background(), b, payload, "envelope-a")
		if err != nil {
			t.Fatal(err)
		}
		clear(envelope.Ciphertext)
		aad, err := custodyContext(bound, true)
		if err != nil {
			t.Fatal(err)
		}
		key, _ := base64.RawURLEncoding.DecodeString(string(bound.Command.CommandID))
		row.CommandPurpose, row.Purpose, row.CommandKey, row.BindingAAD, row.BirthCommand = bound.Command.OperationID, bound.Intent.Purpose, key, aad.AdditionalData(), bound.Command.CommandID
		row.SubjectID, row.EffectIndex, row.ExpiresAt = bound.Intent.SubjectID, int32(bound.Intent.EffectIndex), bound.Intent.ExpiresAt
		if _, err := validateEmailMetadataIntent("deployment-a", tenant, bound.Command.UserID, row); err != nil {
			t.Fatal(c.op, "was not exported for the target user", err)
		}
		if _, err := validateEmailMetadataIntent("deployment-a", tenant, "administrator", row); err == nil {
			t.Fatal(c.op, "was exported for the issuing administrator")
		}
	}
	source, err := NewEmailDeliveryMetadataSource("deployment-a", emailMetadataTemplates())
	if err != nil {
		t.Fatal(err)
	}
	var recovery payloadBinding
	recovery.Command.OperationID = "identity.admin.mfa-recovery-issue"
	recovery.Intent.TemplateID, recovery.Intent.TemplateVersion = "notice-sms", 1
	if ok, err := source.sentByEmail(recovery); ok || err != nil {
		t.Fatal("an SMS admin recovery was not excluded", err)
	}
	recovery.Intent.TemplateID = "unknown"
	if _, err := source.sentByEmail(recovery); !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatal("an admin recovery with an unknown template was not unavailable", err)
	}
}

// A pre-auth OTP signin or MFA login binds only through the kernel's OTP
// delivery origin; without it the anonymous intent is refused, as is a pair
// native Send never records.
func TestEmailDeliveryMetadataReaderBindsOTPSigninThroughItsOrigin(t *testing.T) {
	for _, c := range []struct {
		command, purpose string
		exported         bool
	}{
		{"identity.otp.send", "otp-signin", true},
		{"identity.mfa.otp-send", "otp-mfa", true},
		{"identity.otp.send", "otp-mfa", false},
		{"identity.mfa.otp-send", "otp-signin", false},
	} {
		row, tenant, user := nativeEmailMetadataReadFixture(t, true)
		codec, b, payload := custodyFixture(t)
		b.Deployment = "deployment-a"
		b.Intent.EffectID = row.IntentID
		b.Command.OperationID, b.Command.UserID, b.Command.AnonymousFlowID = c.command, "", "otp-flow"
		b.Intent.Purpose, b.Intent.SubjectID = c.purpose, "otp-flow"
		bound, envelope, err := codec.seal(context.Background(), b, payload, "envelope-a")
		if err != nil {
			t.Fatal(err)
		}
		clear(envelope.Ciphertext)
		aad, err := custodyContext(bound, true)
		if err != nil {
			t.Fatal(err)
		}
		key, _ := base64.RawURLEncoding.DecodeString(string(bound.Command.CommandID))
		row.CommandPurpose, row.Purpose, row.CommandKey, row.BindingAAD = bound.Command.OperationID, bound.Intent.Purpose, key, aad.AdditionalData()
		row.SubjectID, row.EffectIndex, row.ExpiresAt = bound.Intent.SubjectID, int32(bound.Intent.EffectIndex), bound.Intent.ExpiresAt
		row.RegistrationUserID, row.RegistrationAcceptedOnly = nil, nil
		for origin, ok := range map[bool]bool{true: c.exported, false: false} {
			changed := row
			changed.OTPOrigin = origin
			if _, err := validateEmailMetadataIntent("deployment-a", tenant, user, changed); (err == nil) != ok {
				t.Fatal(c.command, c.purpose, "with origin", origin, "accepted:", err == nil)
			}
		}
	}
}
