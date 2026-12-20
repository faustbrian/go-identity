package hibp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

func TestObservedCheckerRequiresOriginalScreeningCommand(t *testing.T) {
	for _, operation := range []string{"identity.password.signup", "identity.password.reset-complete", "identity.password.change"} {
		t.Run(operation, func(t *testing.T) {
			var reads atomic.Int32
			client, _ := checkerFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				reads.Add(1)
				fmt.Fprint(w, "00000000000000000000000000000000000:0\n")
			})
			sink := &observationSink{}
			observed := observedFixture(t, client, sink)
			request := attributedRequest(t, "synthetic-command-binding")
			request.OperationID, request.Action = operation, risk.Action(operation)
			original := request.ReplayID
			other, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			request.Attribution.CommandID = other

			result, err := observed.Check(context.Background(), request)
			if !errors.Is(err, ErrInvalidRequest) || result.Outcome != OutcomeUnavailable || result.BreachCount != 0 || !result.ProviderValidUntil.IsZero() {
				t.Fatal("foreign audit command produced usable screening evidence", err)
			}
			if reads.Load() != 0 || len(result.Events.Records()) != 0 || len(sink.snapshot()) != 0 {
				t.Fatal("foreign audit command reached provider or audit persistence")
			}

			request.Attribution.CommandID = original
			result, err = observed.Check(context.Background(), request)
			if err != nil || result.Outcome != OutcomeNoMatch || result.ReplayID != original || reads.Load() != 1 {
				t.Fatal("original screening command did not remain usable after rejection", err)
			}
			records := sink.snapshot()
			if len(records) != 1 || records[0].Attributes()["command.id"] != string(original) || records[0].Context().CorrelationID() != string(request.Attribution.CorrelationID) {
				t.Fatal("screening command or distinct correlation attribution changed")
			}
		})
	}
}
