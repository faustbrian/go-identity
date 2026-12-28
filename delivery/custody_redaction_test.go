package delivery

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Every custody type that carries content, scopes, provider evidence or
// queue transfer values redacts all fmt verbs and structured logs, and
// refuses implicit JSON serialization, and text serialization where it
// implements encoding.TextMarshaler.
func TestCustodyTypesRedactAndRefuseSerialization(t *testing.T) {
	const marker = "custody-marker-7f3a"
	values := map[string]any{
		"CaptureSender":         &CaptureSender{},
		"CapturedAttempt":       CapturedAttempt{},
		"OutcomeQuery":          OutcomeQuery{},
		"OutcomeObservation":    OutcomeObservation{},
		"OutcomeQueryExecutor":  OutcomeQueryExecutor{},
		"ClaimResult":           ClaimResult{},
		"CompleteRequest":       CompleteRequest{},
		"Template":              Template{},
		"RenderedMessage":       RenderedMessage{},
		"EnqueueScope":          EnqueueScope{},
		"StatusScope":           StatusScope{},
		"MutationScope":         MutationScope{},
		"ReconcileScope":        ReconcileScope{},
		"SignedReceiptCallback": SignedReceiptCallback{Provider: marker, KeyID: marker, Body: []byte(marker)},
		"Attempt":               Attempt{},
		"DeliveryResult":        DeliveryResult{},
		"EnqueueRequest":        EnqueueRequest{},
	}
	for name, value := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if got := fmt.Sprintf(verb, value); got != "delivery(redacted)" || strings.Contains(got, marker) {
				t.Fatalf("%s %s formatted as %q", name, verb, got)
			}
		}
		logger, ok := value.(slog.LogValuer)
		if !ok || logger.LogValue().String() != "delivery(redacted)" {
			t.Fatalf("%s is not redacted in structured logs", name)
		}
		if _, ok := value.(json.Marshaler); !ok {
			t.Fatalf("%s does not refuse JSON serialization itself", name)
		}
		if data, err := json.Marshal(value); !errors.Is(err, ErrSerializationForbidden) || len(data) != 0 {
			t.Fatalf("%s serialized as JSON: %v", name, err)
		}
		if text, ok := value.(encoding.TextMarshaler); ok {
			if data, err := text.MarshalText(); !errors.Is(err, ErrSerializationForbidden) || len(data) != 0 {
				t.Fatalf("%s serialized as text: %v", name, err)
			}
		}
	}
}

// AdmissionUnknownError carries only the command and intent IDs that recovery
// needs, so it serializes them, but its diagnostics stay redacted.
func TestAdmissionUnknownErrorRedactsDiagnostics(t *testing.T) {
	err := AdmissionUnknownError{CommandID: "cmd-marker", IntentID: "intent-marker"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, err); got != "delivery(redacted)" {
			t.Fatalf("%s formatted as %q", verb, got)
		}
	}
	if err.LogValue().String() != "delivery(redacted)" || err.Error() != "delivery: admission outcome unknown" || !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal("admission-unknown diagnostics changed")
	}
}
