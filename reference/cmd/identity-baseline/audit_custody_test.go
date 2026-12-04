package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-audit/memory"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

// The fault is only at the acknowledgement seam: the real native sink has
// already accepted the immutable records when its acknowledgement is lost.
type lostAuditAcknowledgement struct{ audit.Sink }

func (s lostAuditAcknowledgement) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	result, err := s.Sink.AppendBatch(ctx, records)
	if err != nil {
		return result, err
	}
	return audit.BatchResult{}, audit.NewAppendError(audit.AppendUnknown, errors.New("synthetic lost acknowledgement"))
}

func custodyRecord(t *testing.T) audit.Record {
	t.Helper()
	builder, err := identity.NewIdentitySecurityEventV1(clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(t.Context(), identity.SecurityEventInput{Action: identity.SecurityHIBPQueryRange, OccurredAt: time.Now().UTC(), Outcome: audit.OutcomeSucceeded, Reason: identity.SecurityCompleted, TenantID: baselineTenant, CommandID: command, CorrelationID: command, Actor: audit.ActorInput{Kind: audit.ActorSystem, ID: baselineActor}, Subject: identity.SecurityAuthenticationAttempt, SubjectID: string(command), PolicyID: baselineResetPolicy, PolicyVersion: 9, Provider: identity.SecurityProvider{Kind: identity.SecurityProviderHIBP, Profile: identity.SecurityHIBPRange, Version: 1, Result: identity.SecurityProviderAccepted}})
	if err != nil {
		t.Fatal("native security record unavailable")
	}
	return record
}

func custodySink(t *testing.T) *memory.Store {
	t.Helper()
	store, err := memory.New(memory.Config{MaxRecords: 16, MaxBytes: 1 << 20, MaxBatchRecords: 2})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestLocalAuditCustodyPreservesConfigurationFailures(t *testing.T) {
	if _, err := openLocalAuditCustody(t.TempDir(), nil); !errors.Is(err, errLocalProfile) {
		t.Fatal("missing primary bypassed explicit local configuration")
	}
	store, err := memory.New(memory.Config{MaxRecords: 16, MaxBytes: 1 << 20, MaxBatchRecords: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"missing", "public", "symlink"} {
		t.Run(variant, func(t *testing.T) {
			directory := t.TempDir()
			if err := os.Chmod(directory, 0700); err != nil {
				t.Fatal(err)
			}
			switch variant {
			case "missing":
				directory = filepath.Join(directory, "missing")
			case "public":
				if err := os.Chmod(directory, 0755); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				alias := filepath.Join(directory, "alias")
				if err := os.Symlink(directory, alias); err != nil {
					t.Fatal(err)
				}
				directory = alias
			}
			if custody, err := openLocalAuditCustody(directory, store); !errors.Is(err, errCredentials) {
				if custody != nil {
					_ = custody.Close()
				}
				t.Fatal("unsafe local credentials lost their original failure")
			}
		})
	}
}
