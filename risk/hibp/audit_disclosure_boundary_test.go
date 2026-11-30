package hibp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-identity/risk"
)

func TestObservedRequiredAuditTimeoutCannotPublishPositiveEvidence(t *testing.T) {
	for _, neutral := range []bool{false, true} {
		t.Run(map[bool]string{false: "checker", true: "neutral-signal"}[neutral], func(t *testing.T) {
			const raw = "synthetic-required-audit-deadline"
			request := attributedRequest(t, raw)
			request.OperationID = "identity.password.signup"
			request.Action = risk.Action(request.OperationID)
			derived, err := deriveCandidate(context.Background(), request.Candidate, 1024)
			if err != nil {
				t.Fatal(err)
			}
			defer derived.clear()
			client, _ := checkerFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, "%s:17\n", derived.suffix[:])
			})
			sink := &blockedObservationSink{entered: make(chan struct{}, 1), release: make(chan struct{})}
			sink.blocked.Store(true)
			observed, err := NewObservedChecker(client, ObservationConfig{
				Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if neutral {
				provider, buildErr := NewObservedSignalProvider(observed, adapterPolicy(t, time.Hour))
				if buildErr != nil {
					t.Fatal(buildErr)
				}
				signal, assessErr := provider.Assess(ctx, request)
				err = assessErr
				if signal.State != risk.SignalUnavailable || signal.Failure != risk.ProviderUnavailable || !signal.ExpiresAt.IsZero() {
					t.Fatal("expired required audit published usable neutral evidence")
				}
			} else {
				result, checkErr := observed.Check(ctx, request)
				err = checkErr
				if result.Outcome != OutcomeUnavailable || result.BreachCount != 0 || !result.ProviderValidUntil.IsZero() {
					t.Fatal("expired required audit retained positive provider evidence")
				}
				assertErrorDelivery(t, result, err)
			}
			var checkErr *CheckError
			if !errors.Is(err, ErrAuditUnavailable) || !errors.As(err, &checkErr) || ctx.Err() != nil {
				t.Fatal("audit deadline was confused with caller cancellation", err)
			}
			records := checkErr.Events.Records()
			if len(records) != 2 || records[1].Action() != "identity.hibp.detect_match" || checkErr.Events.Disposition() != 0 || checkErr.Events.AppendOutcome() != audit.AppendUnknown || len(sink.snapshot()) != 0 {
				t.Fatal("timed-out submission claimed delivery or lost reconciliation records")
			}
			for _, record := range records {
				encoded, encodeErr := audit.CanonicalJSON(record)
				if encodeErr != nil || !record.RedactionApplied() {
					t.Fatal("audit failure retained an unsafe reconciliation record")
				}
				for _, forbidden := range []string{raw, string(derived.suffix[:]), string(derived.prefix[:]) + string(derived.suffix[:]), "breach_count", "api.pwnedpasswords.com"} {
					if strings.Contains(string(encoded), forbidden) || strings.Contains(fmt.Sprintf("%+v", err), forbidden) {
						t.Fatal("audit timeout disclosed candidate-derived material")
					}
				}
			}
		})
	}
}

func TestRequiredAuditProfilePreserverRejectsExpiredOrUnredactedRecords(t *testing.T) {
	client, wall := checkerFixture(t, func(http.ResponseWriter, *http.Request) { t.Error("redaction boundary performed provider work") })
	sink := &observationSink{}
	observed := observedFixture(t, client, sink)
	request := attributedRequest(t, "synthetic-redaction-boundary")
	redacted, err := observed.builder.Build(context.Background(), observed.eventInput(request))
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: wall.Now})
	if err != nil {
		t.Fatal(err)
	}
	unredacted, err := builder.Build(audit.RecordInput{
		OccurredAt: wall.Now(), Action: redacted.Action(), Outcome: audit.OutcomeSucceeded,
		Actor: request.Attribution.Actor, Subject: audit.SubjectInput{Type: redacted.Subject().Type(), ID: redacted.Subject().ID()},
		Changes: audit.ChangeSetInput{NoChange: true}, Description: "synthetic-unreviewed-diagnostic",
	})
	if err != nil || unredacted.RedactionApplied() {
		t.Fatal("fixture did not retain an unreviewed record", err)
	}
	for _, state := range []string{"cancelled", "expired", "unredacted"} {
		t.Run(state, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			record, want := redacted, error(context.Canceled)
			switch state {
			case "cancelled":
				cancel()
			case "expired":
				var expiredCancel context.CancelFunc
				ctx, expiredCancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				defer expiredCancel()
				want = context.DeadlineExceeded
			case "unredacted":
				record, want = unredacted, ErrAuditUnavailable
			}
			safe, redactErr := (profilePreserver{}).Redact(ctx, record)
			if !errors.Is(redactErr, want) || safe.ID() != "" || safe.Description() != "" || len(safe.Attributes()) != 0 {
				t.Fatal("mandatory redaction returned a usable rejected record", redactErr)
			}
			delivery, _, submitErr := observed.submitBatch(ctx, []audit.Record{record})
			if submitErr == nil || delivery.Disposition != 0 || len(sink.snapshot()) != 0 || strings.Contains(fmt.Sprint(submitErr), unredacted.Description()) {
				t.Fatal("rejected redaction reached persistence or disclosed the unreviewed record", submitErr)
			}
		})
	}
}
