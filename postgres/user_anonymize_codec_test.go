package postgres

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func anonymizeCodecSpec() identity.UserAnonymizeCommandSpec {
	return identity.UserAnonymizeCommandSpec{
		Binding: identity.CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "target-a",
			ActorID: "administrator-a", ActorKind: authorization.SubjectUser,
			OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema,
			SchemaVersion: 1, PolicyID: "administrative-privacy", PolicyVersion: 4, CorrelationID: "anonymize-a",
		},
		ExpectedUserVersion: 1<<63 + 1, ExpectedAuthorityVersion: 1<<63 + 3,
		ExpectedPrivacyEpoch: 1<<63 + 5, ExpectedLegalHoldVersion: ^uint64(0),
		RetentionPolicyVersion: ^uint64(0), Reason: "privacy-request", ConsumerManifestSHA256: [32]byte{1},
	}
}

func anonymizeCodecClaim(t *testing.T, spec identity.UserAnonymizeCommandSpec) claimRequest {
	t.Helper()
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatalf("construct structural anonymization intent: %v", err)
	}
	q, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatalf("map anonymization into the shared journal: %v", err)
	}
	return q
}

func anonymizeCodecResult(spec identity.UserAnonymizeCommandSpec) identity.CommandResult {
	return identity.CommandResult{
		Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audited-anonymization",
		UserAnonymize: &identity.UserAnonymizeReceipt{
			PreviousUserVersion: spec.ExpectedUserVersion, UserVersion: spec.ExpectedUserVersion + 1,
			PreviousAuthorityVersion: spec.ExpectedAuthorityVersion, AuthorityVersion: spec.ExpectedAuthorityVersion + 1,
			PreviousPrivacyEpoch: spec.ExpectedPrivacyEpoch, PrivacyEpoch: spec.ExpectedPrivacyEpoch + 1,
			LegalHold: true, LegalHoldVersion: spec.ExpectedLegalHoldVersion,
			RetentionPolicyVersion: spec.RetentionPolicyVersion, ConsumerManifestSHA256: spec.ConsumerManifestSHA256,
			CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1, Status: identity.RevocationPending,
			ManifestVersion: identity.UserAnonymizeManifestVersion,
		},
	}
}

func TestUserAnonymizeJournalBindsExactIntent(t *testing.T) {
	spec := anonymizeCodecSpec()
	q := anonymizeCodecClaim(t, spec)
	for name, change := range map[string]func(*identity.UserAnonymizeCommandSpec){
		"user version":      func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedUserVersion++ },
		"authority version": func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedAuthorityVersion++ },
		"privacy epoch":     func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedPrivacyEpoch++ },
		"hold version":      func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion-- },
		"retention version": func(s *identity.UserAnonymizeCommandSpec) { s.RetentionPolicyVersion-- },
		"reason":            func(s *identity.UserAnonymizeCommandSpec) { s.Reason = "another-request" },
		"consumer manifest": func(s *identity.UserAnonymizeCommandSpec) { s.ConsumerManifestSHA256[0]++ },
		"target":            func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "target-b" },
		"administrator":     func(s *identity.UserAnonymizeCommandSpec) { s.Binding.ActorID = "administrator-b" },
	} {
		t.Run(name, func(t *testing.T) {
			other := spec
			change(&other)
			if bytes.Equal(anonymizeCodecClaim(t, other).canonical, q.canonical) {
				t.Fatal("different anonymization intent collided with the original canonical input")
			}
		})
	}
}

func TestUserAnonymizeJournalReceiptRoundTrip(t *testing.T) {
	spec := anonymizeCodecSpec()
	// Successors may use the complete uint64 range without JSON float rounding.
	spec.ExpectedUserVersion = ^uint64(0) - 1
	q, original := anonymizeCodecClaim(t, spec), anonymizeCodecResult(spec)
	encoded, err := encodeJournalResult(q, original)
	if err != nil {
		t.Fatalf("encode exact pending receipt: %v", err)
	}
	got, err := decodeJournalResult(q, encoded)
	if err != nil || got.Binding != original.Binding || got.Outcome != original.Outcome || got.AuditEventID != original.AuditEventID ||
		got.UserAnonymize == nil || *got.UserAnonymize != *original.UserAnonymize {
		t.Fatal("shared journal changed the exact full-width pending receipt")
	}
	got.UserAnonymize.LegalHold = false
	if !original.UserAnonymize.LegalHold {
		t.Fatal("decoded receipt aliases its caller's receipt")
	}
	q.source = nil // Exact-scope observation retains structural original metadata.
	if _, err := decodeJournalResult(q, encoded); err != nil {
		t.Fatal("scope-only journal observation requires a new live command")
	}
}

func TestUserAnonymizeJournalRejectsDifferentOriginalReceipt(t *testing.T) {
	spec := anonymizeCodecSpec()
	q, original := anonymizeCodecClaim(t, spec), anonymizeCodecResult(spec)
	for name, change := range map[string]func(*identity.UserAnonymizeReceipt){
		"user version":      func(r *identity.UserAnonymizeReceipt) { r.PreviousUserVersion++; r.UserVersion++ },
		"authority version": func(r *identity.UserAnonymizeReceipt) { r.PreviousAuthorityVersion++; r.AuthorityVersion++ },
		"privacy epoch":     func(r *identity.UserAnonymizeReceipt) { r.PreviousPrivacyEpoch++; r.PrivacyEpoch++ },
		"hold version":      func(r *identity.UserAnonymizeReceipt) { r.LegalHoldVersion-- },
		"retention version": func(r *identity.UserAnonymizeReceipt) { r.RetentionPolicyVersion-- },
		"consumer manifest": func(r *identity.UserAnonymizeReceipt) { r.ConsumerManifestSHA256[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed, receipt := original, *original.UserAnonymize
			change(&receipt)
			changed.UserAnonymize = &receipt
			if changed.Validate() != nil {
				t.Fatal("fixture must remain structurally valid but belong to different original intent")
			}
			if _, err := encodeJournalResult(q, changed); err == nil {
				t.Fatal("encoded a committed receipt for different original intent")
			}
			wire, err := json.Marshal(journalResultWire{CommandResult: changed})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeJournalResult(q, wire); err == nil {
				t.Fatal("decoded a committed receipt for different original intent")
			}
		})
	}
}

func TestUserAnonymizeJournalPreservesNonterminalOutcomes(t *testing.T) {
	spec := anonymizeCodecSpec()
	q := anonymizeCodecClaim(t, spec)
	aborted := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeNotCommitted}
	wire, err := encodeJournalResult(q, aborted)
	if err != nil {
		t.Fatal("shared journal rejected proven noncommit")
	}
	if got, err := decodeJournalResult(q, wire); err != nil || got != aborted {
		t.Fatal("shared journal changed proven noncommit")
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress} {
		result := identity.CommandResult{Binding: spec.Binding, Outcome: outcome}
		if outcome == identity.CommitOutcomeInProgress {
			result.RetryAfter = time.Second
		}
		if result.Validate() != nil {
			t.Fatal("fixture must be a valid nonterminal observation")
		}
		if _, err := encodeJournalResult(q, result); err == nil {
			t.Fatal("nonterminal observation was persisted as a terminal receipt")
		}
	}
}
