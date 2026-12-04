package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

func TestProviderUnlinkEnvelopeKeepsOriginalBindingAcrossRelayRetries(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 4, 8, 0, 0, 123000, time.UTC)
	id := strings.Repeat("a", 64)
	payload, err := json.Marshal(providerUnlinkEvent{
		Profile: "identity-lifecycle-v1", ID: id, CommandID: command, TenantID: "tenant", UserID: "user",
		OperationID: accountUnlinkOperation, EventType: providerUnlinkTopic, EventIndex: new(uint16(2)),
		SubjectType: "account", SubjectID: "account", BeforeVersion: "2", AfterVersion: "3", OccurredAt: at.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope := outbox.Envelope{ID: id, Topic: providerUnlinkTopic, PayloadVersion: 1, Payload: payload,
		Metadata:    map[string]string{"identity.command_id": string(command), "identity.tenant_id": "tenant"},
		OrderingKey: strings.Repeat("b", 64), IdempotencyKey: id, CreatedAt: at, AvailableAt: at}
	want := sha256.Sum256(envelope.CanonicalJSON())
	envelope.AvailableAt, envelope.Attempts = at.Add(time.Minute), 3
	scope, index, digest, err := decodeProviderUnlinkEnvelope(envelope)
	if err != nil || scope != (unlinkRevocationScope{TenantID: "tenant", UserID: "user", AccountID: "account", CommandID: command, BeforeVersion: 2, AfterVersion: 3}) ||
		index != 2 || digest != want {
		t.Fatal("redelivery changed the original unlink binding", err)
	}
}
