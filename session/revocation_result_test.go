package session_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func revocationResultCommandID(t *testing.T) identity.CommandID {
	t.Helper()
	id, err := identity.ParseCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRevocationResultPreservesExactHistoricalObservation(t *testing.T) {
	command := revocationResultCommandID(t)
	for _, spec := range []session.RevocationResultSpec{
		{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationPending, AuthorityVersion: 1},
		{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationCompleted, AuthorityVersion: math.MaxUint64},
		{CommandID: command, Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationUnknown},
		{CommandID: command, Outcome: identity.CommitOutcomeNotCommitted},
		{CommandID: command, Outcome: identity.CommitOutcomeConflict},
		{CommandID: command, Outcome: identity.CommitOutcomeInProgress},
	} {
		t.Run(fmt.Sprintf("outcome-%d-status-%d", spec.Outcome, spec.Status), func(t *testing.T) {
			result, err := session.NewRevocationResult(spec)
			if err != nil {
				t.Fatal("valid observation rejected", err)
			}
			got, err := result.Bindings()
			if err != nil || got != spec {
				t.Fatal("exact command and historical outcome changed", err)
			}
		})
	}
}

func TestRevocationResultRejectsInventedAuthorityAndPropagation(t *testing.T) {
	command := revocationResultCommandID(t)
	cases := []struct {
		name string
		spec session.RevocationResultSpec
	}{
		{"zero", session.RevocationResultSpec{}},
		{"missing-command", session.RevocationResultSpec{Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationUnknown}},
		{"malformed-command", session.RevocationResultSpec{CommandID: "caller-command", Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationUnknown}},
		{"zero-command", session.RevocationResultSpec{CommandID: "AAAAAAAAAAAAAAAAAAAAAA", Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationUnknown}},
		{"invalid-outcome", session.RevocationResultSpec{CommandID: command}},
		{"unsupported-outcome", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcome(255)}},
		{"committed-no-status", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeCommitted, AuthorityVersion: 1}},
		{"committed-unknown-status", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationUnknown, AuthorityVersion: 1}},
		{"committed-unsupported-status", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationStatus(255), AuthorityVersion: 1}},
		{"committed-no-version", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationPending}},
		{"unknown-no-status", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeUnknown}},
		{"unknown-pending", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationPending}},
		{"unknown-completed", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationCompleted}},
		{"unknown-version", session.RevocationResultSpec{CommandID: command, Outcome: identity.CommitOutcomeUnknown, Status: identity.RevocationUnknown, AuthorityVersion: 1}},
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		for _, status := range []identity.RevocationStatus{identity.RevocationPending, identity.RevocationCompleted, identity.RevocationUnknown, identity.RevocationStatus(255)} {
			cases = append(cases, struct {
				name string
				spec session.RevocationResultSpec
			}{fmt.Sprintf("noncommitted-%d-status-%d", outcome, status), session.RevocationResultSpec{CommandID: command, Outcome: outcome, Status: status}})
		}
		cases = append(cases, struct {
			name string
			spec session.RevocationResultSpec
		}{fmt.Sprintf("noncommitted-%d-version", outcome), session.RevocationResultSpec{CommandID: command, Outcome: outcome, AuthorityVersion: 1}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := session.NewRevocationResult(tc.spec)
			if !errors.Is(err, session.ErrInvalidRevocationResult) || result != (session.RevocationResult{}) {
				t.Fatal("invalid observation returned usable custody", err)
			}
			if got, err := result.Bindings(); !errors.Is(err, session.ErrInvalidRevocationResult) || got != (session.RevocationResultSpec{}) {
				t.Fatal("failed construction disclosed bindings", err)
			}
		})
	}
}

func TestRevocationResultOwnsImmutableBindings(t *testing.T) {
	want := session.RevocationResultSpec{CommandID: revocationResultCommandID(t), Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationPending, AuthorityVersion: 7}
	input := want
	result, err := session.NewRevocationResult(input)
	if err != nil {
		t.Fatal(err)
	}
	input.CommandID, input.Status, input.AuthorityVersion = "changed", identity.RevocationCompleted, 8
	borrowed, err := result.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	borrowed.Outcome, borrowed.Status, borrowed.AuthorityVersion = identity.CommitOutcomeUnknown, identity.RevocationUnknown, 0
	copyResult := result
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			got, err := copyResult.Bindings()
			if err != nil || got != want {
				t.Error("caller mutation or concurrent read changed historical observation", err)
			}
		})
	}
	readers.Wait()
}

func TestRevocationResultWithholdsImplicitDisclosure(t *testing.T) {
	spec := session.RevocationResultSpec{CommandID: revocationResultCommandID(t), Outcome: identity.CommitOutcomeCommitted, Status: identity.RevocationCompleted, AuthorityVersion: 7}
	result, err := session.NewRevocationResult(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []interface {
		MarshalText() ([]byte, error)
		LogValue() slog.Value
	}{spec, result, session.RevocationResultSpec{}, session.RevocationResult{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			text := fmt.Sprintf(verb, value)
			if !strings.Contains(text, "redacted") || strings.Contains(text, string(spec.CommandID)) {
				t.Fatal("implicit formatting disclosed observation")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("implicit JSON export accepted", err)
		}
		if bytes, err := value.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) || bytes != nil {
			t.Fatal("implicit text export accepted", err)
		}
		if text := value.LogValue().String(); !strings.Contains(text, "redacted") || strings.Contains(text, string(spec.CommandID)) {
			t.Fatal("structured logging disclosed observation")
		}
	}
}
