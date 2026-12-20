package postgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestEmailVerificationHistorySelectedProjectionPreservesCanonicalAndActualTransitions(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 123456000, time.UTC)
	identifiers := []emailHistoryIdentifier{{ID: "email-a", CanonicalValue: "first@example.invalid", Version: 2, VerificationVersion: 2, State: identity.VerificationVerified, Verified: true, VerifiedAt: at}}
	history := []emailVerificationHistoryRow{
		{IdentifierID: "email-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierVersion: 1, VerificationVersion: 1, State: identity.VerificationPending, At: at.Add(-time.Minute)},
		{IdentifierID: "email-a", CommandID: "AgICAgICAgICAgICAgICAg", IdentifierVersion: 2, VerificationVersion: 2, State: identity.VerificationVerified, At: at, VerifiedAt: at},
	}
	content, err := encodeEmailHistoryExport(identifiers, history)
	if err != nil {
		t.Fatal("genuine native verification chain was not portable", err)
	}
	var result struct {
		Schema      string           `json:"schema"`
		Identifiers []map[string]any `json:"identifiers"`
		History     []map[string]any `json:"verification_history"`
	}
	if json.Unmarshal(content, &result) != nil || result.Schema != "identity.email.verification-history.v1" || len(result.Identifiers) != 1 || len(result.History) != 2 || result.Identifiers[0]["canonical_value"] != "first@example.invalid" || result.History[1]["state"] != "verified" || result.History[0]["state"] != "pending" {
		t.Fatal("selected export lost canonical address or actual ordered history")
	}
	if result.History[1]["verified_at"] != at.Format(time.RFC3339Nano) || result.History[1]["recorded_at"] != at.Format(time.RFC3339Nano) || len(result.History[0]) != 7 || len(result.History[1]) != 8 {
		t.Fatal("history allowlist or native microsecond timestamp changed")
	}
}

func TestEmailVerificationHistoryRejectsInventedCoverageAndRetainsRemoval(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	first := emailVerificationHistoryRow{IdentifierID: "email-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierVersion: 1, VerificationVersion: 1, State: identity.VerificationVerified, At: at, VerifiedAt: at}
	removed := emailVerificationHistoryRow{IdentifierID: "email-a", CommandID: "AgICAgICAgICAgICAgICAg", IdentifierVersion: 2, VerificationVersion: 2, State: identity.VerificationRevoked, At: at.Add(time.Minute), VerifiedAt: at, Removed: true}
	if content, err := encodeEmailHistoryExport(nil, []emailVerificationHistoryRow{first, removed}); err != nil || len(content) == 0 {
		t.Fatal("actual retained removal history became fabricated absence", err)
	}
	for _, history := range [][]emailVerificationHistoryRow{{first}, {removed}, {first, first}, {removed, first}} {
		if content, err := encodeEmailHistoryExport(nil, history); err == nil || content != nil {
			t.Fatal("missing current target, initial coverage, or monotonic history produced a fragment")
		}
	}
	identifier := emailHistoryIdentifier{ID: "email-a", CanonicalValue: "first@example.invalid", Version: 1, VerificationVersion: 1, State: identity.VerificationVerified, Verified: true, VerifiedAt: at}
	if content, err := encodeEmailHistoryExport([]emailHistoryIdentifier{identifier}, nil); err == nil || content != nil {
		t.Fatal("old current identifier manufactured historical coverage")
	}
	if content, err := encodeEmailHistoryExport(nil, nil); err != nil || len(content) != 0 {
		t.Fatal("qualified never-email subject did not remain empty", err)
	}
}

func TestEmailVerificationHistoryExportRequiresOriginalWork(t *testing.T) {
	p := NewEmailWithVerificationHistoryPrivacyExportContributor()
	if position, err := p.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("missing original Work manufactured a email history cut")
	}
	if out, err := p.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || out != (PrivacyExportFragmentCapture{}) {
		t.Fatal("missing original Work manufactured a email history fragment")
	}
}

func TestEmailVerificationHistoryRejectsBrokenNativeChainWithoutPartialData(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	valid := emailVerificationHistoryRow{IdentifierID: "email-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierVersion: 1, VerificationVersion: 1, State: identity.VerificationVerified, At: at, VerifiedAt: at}
	current := emailHistoryIdentifier{ID: "email-a", CanonicalValue: "first@example.invalid", Version: 1, VerificationVersion: 1, State: identity.VerificationVerified, Verified: true, VerifiedAt: at}
	for _, change := range []func(*emailVerificationHistoryRow){
		func(r *emailVerificationHistoryRow) { r.IdentifierVersion = 2 },
		func(r *emailVerificationHistoryRow) { r.VerificationVersion = 2 },
		func(r *emailVerificationHistoryRow) { r.CommandID = "not-canonical" },
		func(r *emailVerificationHistoryRow) { r.State = 0 },
		func(r *emailVerificationHistoryRow) { r.Removed = true },
		func(r *emailVerificationHistoryRow) { r.At = time.Time{} },
		func(r *emailVerificationHistoryRow) { r.At = at.Add(time.Nanosecond) },
		func(r *emailVerificationHistoryRow) { r.VerifiedAt = at.Add(time.Second) },
	} {
		row := valid
		change(&row)
		if content, err := encodeEmailHistoryExport([]emailHistoryIdentifier{current}, []emailVerificationHistoryRow{row}); err == nil || content != nil {
			t.Fatal("malformed or inferred history produced partial portable bytes")
		}
	}
	if content, err := encodeEmailHistoryExport(nil, make([]emailVerificationHistoryRow, maximumEmailVerificationHistoryExport+1)); err == nil || content != nil {
		t.Fatal("over-budget verification history was truncated instead of unavailable")
	}
}
