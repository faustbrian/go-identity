package postgres

import (
	"context"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func emailDeliveryProjectionFixture() EmailDeliveryMetadata {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	return EmailDeliveryMetadata{TenantID: "tenant", SubjectID: "user", Intents: []EmailDeliveryIntentMetadata{{IntentID: "0000000000000000000000000000000000000000000000000000000000000001", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Purpose: "identity.email.verification-request", LocalState: "planned", StatusVersion: 1, CreatedAt: at, ExpiresAt: at.Add(time.Minute)}}}
}

func TestEmailDeliveryMetadataCheckedCutBindsScopeAndRejectsOverflow(t *testing.T) {
	data := emailDeliveryProjectionFixture()
	position, err := emailDeliveryMetadataPosition("tenant", "user", data)
	if err != nil || position != 1 {
		t.Fatal("original delivery status version lost", err)
	}
	if combined, err := emailDeliveryCombinedPosition(2, position); err != nil || combined != 3 {
		t.Fatal("combined original owner cuts lost", err)
	}
	for _, edit := range []func(*EmailDeliveryMetadata){
		func(m *EmailDeliveryMetadata) { m.TenantID = "other" },
		func(m *EmailDeliveryMetadata) { m.SubjectID = "other" },
		func(m *EmailDeliveryMetadata) { m.Intents[0].Purpose = "identity.password.reset" },
		func(m *EmailDeliveryMetadata) { m.Intents[0].StatusVersion = 0 },
		func(m *EmailDeliveryMetadata) { m.Intents[0].IntentID = "not-native" },
		func(m *EmailDeliveryMetadata) { m.Intents[0].CreatedAt = time.Time{} },
	} {
		changed := emailDeliveryProjectionFixture()
		edit(&changed)
		if value, err := emailDeliveryMetadataPosition("tenant", "user", changed); err == nil || value != 0 {
			t.Fatal("foreign or malformed delivery metadata manufactured a cut")
		}
	}
	data.Intents = append(data.Intents, data.Intents[0])
	if _, err := emailDeliveryMetadataPosition("tenant", "user", data); err == nil {
		t.Fatal("duplicate retained intent counted twice")
	}
	if value, err := emailDeliveryCombinedPosition(1, math.MaxUint64); err == nil || value != 0 {
		t.Fatal("overflow aliased an old original cut")
	}
}

type unavailableEmailDeliveryMetadataSource struct{}

func (unavailableEmailDeliveryMetadataSource) CaptureEmailDeliveryMetadata(context.Context, EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error) {
	return EmailDeliveryMetadata{}, identity.UnavailableError{}
}

func TestEmailDeliveryCombinedExporterRejectsUnboundWork(t *testing.T) {
	owner, err := NewEmailWithDeliveryHistoryPrivacyExportContributor(unavailableEmailDeliveryMetadataSource{})
	if err != nil {
		t.Fatal(err)
	}
	if cut, err := owner.CapturePrivacyExportCut(t.Context(), PrivacyExportCutWork{}); err == nil || cut != 0 {
		t.Fatal("unbound Work fabricated combined cut")
	}
	if result, err := owner.CapturePrivacyExportFragment(t.Context(), PrivacyExportFragmentWork{}); err == nil || result != (PrivacyExportFragmentCapture{}) {
		t.Fatal("unbound Work staged email metadata")
	}
}

func TestEmailDeliveryMetadataPreservesNativeClockFacts(t *testing.T) {
	data := emailDeliveryProjectionFixture()
	// The native tables retain clock_timestamp facts, not monotonic durations.
	// A clock correction must not make an otherwise valid retained row unusable.
	completed := data.Intents[0].CreatedAt.Add(-2 * time.Millisecond)
	data.Intents[0].Attempts = []EmailDeliveryAttemptMetadata{{Generation: 1, Number: 1, StartedAt: data.Intents[0].CreatedAt.Add(-time.Millisecond), CompletedAt: &completed, Outcome: "accepted"}}
	if _, err := emailDeliveryMetadataPosition("tenant", "user", data); err != nil {
		t.Fatal("native clock facts were replaced by an unsupported chronological policy", err)
	}
	data.Intents[0].ExpiresAt = data.Intents[0].CreatedAt.Add(-time.Millisecond)
	if _, err := emailDeliveryMetadataPosition("tenant", "user", data); err != nil {
		t.Fatal("native expiry/creation clock correction hid retained metadata", err)
	}
}
