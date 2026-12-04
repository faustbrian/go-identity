package auditcustody

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestCustodyReconcilesUnknownOriginalAfterRestart(t *testing.T) {
	ctx := t.Context()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	store := custodySink(t)
	record := custodyRecord(t)
	canonical, _ := audit.CanonicalJSON(record)
	parsed, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
	if err != nil || parsed.RedactionApplied() {
		t.Fatal("native decoder unexpectedly trusts serialized privacy policy")
	}
	if _, err := store.Append(ctx, parsed); !errors.Is(err, audit.ErrRedactionRequired) {
		t.Fatal("native persistence accepted a decoded record without privacy policy")
	}
	custody, err := openTestCustody(directory, lostAuditAcknowledgement{store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := custody.Append(ctx, record); err == nil || audit.AppendOutcomeOf(err) != audit.AppendUnknown {
		t.Fatal("lost primary acknowledgement became usable audit evidence")
	}
	entries, err := os.ReadDir(filepath.Join(directory, "audit-custody"))
	if err != nil || len(entries) != 1 {
		t.Fatal("unknown original event lost durable recovery custody")
	}
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openTestCustody(directory, store)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.Reconcile(ctx); err != nil {
		t.Fatal("original native event cannot reconcile after restart", err)
	}
	if err := reopened.Reconcile(ctx); err != nil {
		t.Fatal("confirmed reconciliation is not repeatable", err)
	}
	tenant, _ := audit.Tenant(baselineTenant)
	query, _ := audit.NewQuery(audit.QueryInput{Tenant: tenant, RecordID: record.ID(), Limit: 2})
	page, err := store.Query(ctx, query)
	if err != nil || len(page.Records) != 1 {
		t.Fatal("reconciliation lost or duplicated native event identity")
	}
	recovered, _ := audit.CanonicalJSON(page.Records[0])
	if !bytes.Equal(recovered, canonical) {
		t.Fatal("reconciliation changed original native bytes")
	}
	entries, err = os.ReadDir(filepath.Join(directory, "audit-custody"))
	if err != nil || len(entries) != 0 {
		t.Fatal("confirmed audit delivery left stale recovery custody")
	}
}

func TestCustodyRequiresDirectoryAcknowledgementBeforePrimary(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	store := custodySink(t)
	custody, err := openTestCustody(directory, store)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	record := custodyRecord(t)
	acknowledge := custody.syncDirectory
	custody.syncDirectory = func(*os.Root) error { return errors.New("synthetic directory acknowledgement failure") }
	for range 2 {
		if _, err := custody.Append(t.Context(), record); !errors.Is(err, ErrRetentionUnconfirmed) || audit.AppendOutcomeOf(err) != audit.AppendRejected {
			t.Fatal("unacknowledged custody reached the primary sink")
		}
	}
	tenant, _ := audit.Tenant(baselineTenant)
	query, _ := audit.NewQuery(audit.QueryInput{Tenant: tenant, RecordID: record.ID(), Limit: 2})
	page, err := store.Query(t.Context(), query)
	if err != nil || len(page.Records) != 0 {
		t.Fatal("primary persisted despite failed original or repeated custody acknowledgement")
	}
	custody.syncDirectory = acknowledge
	if err := custody.Reconcile(t.Context()); err != nil {
		t.Fatal("original custody did not recover after directory acknowledgement")
	}
	page, err = store.Query(t.Context(), query)
	if err != nil || len(page.Records) != 1 {
		t.Fatal("custody recovery lost original event")
	}
}

func TestCustodyDeniesCancelledAndUnsafeReentry(t *testing.T) {
	for _, variant := range []string{"cancelled", "public", "symlink", "digest", "privacy"} {
		t.Run(variant, func(t *testing.T) {
			directory := t.TempDir()
			if err := os.Chmod(directory, 0700); err != nil {
				t.Fatal(err)
			}
			store := custodySink(t)
			custody, err := openTestCustody(directory, store)
			if err != nil {
				t.Fatal(err)
			}
			defer custody.Close()
			record := custodyRecord(t)
			canonical, _ := audit.CanonicalJSON(record)
			if variant == "privacy" {
				// Canonical field position is stable; add this disallowed field in
				// that position so the official parser, not syntax, is exercised.
				canonical = bytes.Replace(canonical, []byte(`"actor":`), []byte(`"description":"unapproved-private-field","actor":`), 1)
				if _, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits()); err != nil {
					t.Fatal("privacy fixture is not an otherwise valid canonical record")
				}
			}
			raw, _ := json.Marshal([]json.RawMessage{canonical})
			name := auditCustodyName(raw)
			path := filepath.Join(directory, "audit-custody", name)
			if variant == "digest" {
				path = filepath.Join(directory, "audit-custody", "mismatched.json")
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if variant == "public" {
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if variant == "symlink" {
				outside := filepath.Join(directory, "outside.json")
				if err := os.Rename(path, outside); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, path); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if variant == "cancelled" {
				cancel()
			}
			if err := custody.Reconcile(ctx); err == nil {
				t.Fatal("unsafe or cancelled recovery reached primary acknowledgement")
			}
			tenant, _ := audit.Tenant(baselineTenant)
			query, _ := audit.NewQuery(audit.QueryInput{Tenant: tenant, RecordID: record.ID(), Limit: 2})
			page, err := store.Query(t.Context(), query)
			if err != nil || len(page.Records) != 0 {
				t.Fatal("unsafe recovery persisted a record")
			}
		})
	}
}

func TestCustodyRecoversAtCapacityAfterPublicationCrash(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := memory.New(memory.Config{MaxRecords: 256, MaxBytes: 1 << 20, MaxBatchRecords: 2})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := openTestCustody(directory, store)
	if err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(directory, "audit-custody")
	for index := range 256 {
		record := custodyRecord(t)
		canonical, _ := audit.CanonicalJSON(record)
		raw, _ := json.Marshal([]json.RawMessage{canonical})
		path := filepath.Join(spool, auditCustodyName(raw))
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if index == 255 {
			// The complete synced file still has its staging name when the
			// process crashes after hard-link publication, before defer runs.
			if err := os.Link(path, filepath.Join(spool, ".pending-00000000000000000000000000000000")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openTestCustody(directory, store)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.Reconcile(t.Context()); err != nil {
		t.Fatal("at-capacity publication crash permanently blocks original audit recovery", err)
	}
	tenant, _ := audit.Tenant(baselineTenant)
	query, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, Limit: 256})
	if err != nil {
		t.Fatal(err)
	}
	page, err := store.Query(t.Context(), query)
	if err != nil || len(page.Records) != 256 {
		t.Fatal("capacity recovery lost original retained batches")
	}
	entries, err := os.ReadDir(spool)
	if err != nil || len(entries) != 0 {
		t.Fatal("publication leftovers continued to consume audit capacity")
	}
}

func openTestCustody(directory string, primary audit.Sink) (*Custody, error) {
	privacy, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true, AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "provider.kind", "provider.profile", "provider.version", "provider.result", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version", "scope.impersonation_grant_id"}})
	if err != nil {
		return nil, err
	}
	return Open(directory, "audit-custody", primary, privacy)
}

const (
	baselineTenant      = "AAAAAAAAAAAAAAAAAAAAAQ"
	baselineActor       = "AAAAAAAAAAAAAAAAAAAAAw"
	baselineResetPolicy = "AAAAAAAAAAAAAAAAAAAABQ"
)

type observedAuditSink struct {
	audit.Sink
	batches int
}

func (s *observedAuditSink) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	s.batches++
	return s.Sink.AppendBatch(ctx, records)
}

func TestPairedAppendRetainsOnlyOriginalEvent(t *testing.T) {
	ctx := t.Context()
	store := custodySink(t)
	primary := &observedAuditSink{Sink: store}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	custody, err := openTestCustody(directory, primary)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	record := custodyRecord(t)
	canonical, err := audit.CanonicalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	called := 0
	result, err := custody.AppendPaired(ctx, record, func(ctx context.Context, retained audit.Record) (audit.AppendResult, error) {
		called++
		count, pendingErr := custody.Pending(ctx)
		checks, checkErr := audit.CanonicalJSON(retained)
		if pendingErr != nil || count != 1 || checkErr != nil || !bytes.Equal(checks, canonical) {
			t.Fatal("original canonical event not retained before primary append", count, pendingErr, checkErr)
		}
		if err := custody.Reconcile(ctx); err != nil || primary.batches != 0 {
			t.Fatal("reconciliation submitted an audit-only row while the paired append was still active", err)
		}
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendUnknown, errors.New("paired acknowledgement lost"))
	})
	if called != 1 || primary.batches != 0 || result.RecordID != "" || audit.AppendOutcomeOf(err) != audit.AppendUnknown {
		t.Fatal("unknown paired append fell back to the ordinary sink or reported success", result, err)
	}
	if err := custody.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if count, err := custody.Pending(ctx); err != nil || count != 0 || called != 1 || primary.batches != 1 {
		t.Fatal("reconciliation did not resolve only the original event", count, err)
	}
	tenant, _ := audit.Tenant(baselineTenant)
	query, _ := audit.NewQuery(audit.QueryInput{Tenant: tenant, RecordID: record.ID(), Limit: 2})
	page, err := store.Query(ctx, query)
	if err != nil || len(page.Records) != 1 {
		t.Fatal("original event not reconciled exactly once", err)
	}
	recovered, err := audit.CanonicalJSON(page.Records[0])
	if err != nil || !bytes.Equal(recovered, canonical) {
		t.Fatal("reconciliation changed the original bytes", err)
	}
}

func TestPairedAppendRequiresMatchingAcknowledgement(t *testing.T) {
	ctx := t.Context()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	primary := &observedAuditSink{Sink: custodySink(t)}
	custody, err := openTestCustody(directory, primary)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	record := custodyRecord(t)
	if _, err := custody.AppendPaired(ctx, record, func(context.Context, audit.Record) (audit.AppendResult, error) {
		return audit.AppendResult{RecordID: "another-record", Status: audit.AppendAccepted}, nil
	}); audit.AppendOutcomeOf(err) != audit.AppendUnknown {
		t.Fatal("nonmatching acknowledgement released custody", err)
	}
	if count, err := custody.Pending(ctx); err != nil || count != 1 {
		t.Fatal("nonmatching acknowledgement lost the original event", count, err)
	}
	if result, err := custody.AppendPaired(ctx, record, primary.Sink.Append); err != nil || result.RecordID != record.ID() {
		t.Fatal("successful exact paired acknowledgement was lost", result, err)
	}
	if count, err := custody.Pending(ctx); err != nil || count != 0 || primary.batches != 0 {
		t.Fatal("known paired append did not only remove the retained event", count, err)
	}
}

func TestPendingCountsOnlySelectedCustodyWithoutPrimaryIO(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	primary := &observedAuditSink{Sink: custodySink(t)}
	custody, err := openTestCustody(directory, lostAuditAcknowledgement{primary})
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	if _, err := custody.AppendBatch(t.Context(), []audit.Record{custodyRecord(t), custodyRecord(t)}); audit.AppendOutcomeOf(err) != audit.AppendUnknown {
		t.Fatal("lost batch acknowledgement did not retain original custody", err)
	}
	if count, err := custody.Pending(t.Context()); err != nil || count != 1 {
		t.Fatal("pending did not count the retained batch", count, err)
	}
	isolated, err := Open(directory, "audit-investigation-custody", primary, custody.privacy)
	if err != nil {
		t.Fatal(err)
	}
	defer isolated.Close()
	if count, err := isolated.Pending(t.Context()); err != nil || count != 0 {
		t.Fatal("pending crossed the selected operation directory", count, err)
	}
	if err := isolated.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if primary.batches != 1 {
		t.Fatal("pending or isolated reconciliation contacted the primary sink")
	}
	if err := custody.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openTestCustody(directory, primary)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if count, err := reopened.Pending(t.Context()); err != nil || count != 1 {
		t.Fatal("restart lost pending original custody", count, err)
	}
	if err := reopened.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count, err := reopened.Pending(t.Context()); err != nil || count != 0 {
		t.Fatal("acknowledged originals still counted as pending", count, err)
	}
}

func TestPendingDeniesCancelledAndOverCapacityInspection(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	custody, err := openTestCustody(directory, custodySink(t))
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := custody.Pending(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled pending inspection reported readiness", err)
	}
	for index := range 257 {
		name := auditCustodyName([]byte{byte(index), byte(index >> 8)})
		if err := os.WriteFile(filepath.Join(directory, "audit-custody", name), []byte("[]"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := custody.Pending(t.Context()); !errors.Is(err, audit.ErrBackpressure) {
		t.Fatal("over-capacity pending inspection reported readiness", err)
	}
}

func TestOpenRejectsUnconfinedProfiles(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	fixture, err := openTestCustody(directory, custodySink(t))
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	for _, profile := range []string{"", ".", "..", "../outside", "nested/child", "nested\\child", "/absolute", "nul\x00child"} {
		if custody, err := Open(directory, profile, fixture.primary, fixture.privacy); !errors.Is(err, audit.ErrInvalidArgument) {
			if custody != nil {
				_ = custody.Close()
			}
			t.Fatal("unconfined profile was accepted", err)
		}
	}
	if custody, err := Open(directory, "audit-investigation-custody", fixture.primary, nil); !errors.Is(err, audit.ErrInvalidArgument) {
		if custody != nil {
			_ = custody.Close()
		}
		t.Fatal("missing operation privacy policy was accepted", err)
	}
}
