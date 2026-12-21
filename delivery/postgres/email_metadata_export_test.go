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
	source, err := NewEmailDeliveryMetadataSource("deployment-a")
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
