package postgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestPhoneVerificationHistorySelectedProjectionPreservesCanonicalAndActualTransitions(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 123456000, time.UTC)
	identifiers := []phoneHistoryIdentifier{{ID: "phone-a", CanonicalValue: "+12025550123", Version: 2, VerificationVersion: 2, State: identity.VerificationVerified, Verified: true, VerifiedAt: at}}
	history := []phoneVerificationHistoryRow{
		{IdentifierID: "phone-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierVersion: 1, VerificationVersion: 1, State: identity.VerificationPending, At: at.Add(-time.Minute)},
		{IdentifierID: "phone-a", CommandID: "AgICAgICAgICAgICAgICAg", IdentifierVersion: 2, VerificationVersion: 2, State: identity.VerificationVerified, At: at, VerifiedAt: at},
	}
	content, err := encodePhoneHistoryExport(identifiers, history)
	if err != nil {
		t.Fatal("genuine native verification chain was not portable", err)
	}
	var result struct {
		Schema      string           `json:"schema"`
		Identifiers []map[string]any `json:"identifiers"`
		History     []map[string]any `json:"verification_history"`
	}
	if json.Unmarshal(content, &result) != nil || result.Schema != "identity.phone.verification-history.v1" || len(result.Identifiers) != 1 || len(result.History) != 2 || result.Identifiers[0]["canonical_value"] != "+12025550123" || result.History[1]["state"] != "verified" || result.History[0]["state"] != "pending" {
		t.Fatal("selected export lost canonical number or actual ordered history")
	}
	if result.History[1]["verified_at"] != at.Format(time.RFC3339Nano) || result.History[1]["recorded_at"] != at.Format(time.RFC3339Nano) || len(result.History[0]) != 7 || len(result.History[1]) != 8 {
		t.Fatal("history allowlist or native microsecond timestamp changed")
	}
}

func TestPhoneVerificationHistoryRejectsInventedCoverageAndRetainsRemoval(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	first := phoneVerificationHistoryRow{IdentifierID: "phone-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierVersion: 1, VerificationVersion: 1, State: identity.VerificationVerified, At: at, VerifiedAt: at}
	removed := phoneVerificationHistoryRow{IdentifierID: "phone-a", CommandID: "AgICAgICAgICAgICAgICAg", IdentifierVersion: 2, VerificationVersion: 2, State: identity.VerificationRevoked, At: at.Add(time.Minute), VerifiedAt: at, Removed: true}
	if content, err := encodePhoneHistoryExport(nil, []phoneVerificationHistoryRow{first, removed}); err != nil || len(content) == 0 {
		t.Fatal("actual retained removal history became fabricated absence", err)
	}
	for _, history := range [][]phoneVerificationHistoryRow{{first}, {removed}, {first, first}, {removed, first}} {
		if content, err := encodePhoneHistoryExport(nil, history); err == nil || content != nil {
			t.Fatal("missing current target, initial coverage, or monotonic history produced a fragment")
		}
	}
	identifier := phoneHistoryIdentifier{ID: "phone-a", CanonicalValue: "+12025550123", Version: 1, VerificationVersion: 1, State: identity.VerificationVerified, Verified: true, VerifiedAt: at}
	if content, err := encodePhoneHistoryExport([]phoneHistoryIdentifier{identifier}, nil); err == nil || content != nil {
		t.Fatal("old current identifier manufactured historical coverage")
	}
	if content, err := encodePhoneHistoryExport(nil, nil); err != nil || len(content) != 0 {
		t.Fatal("qualified never-phone subject did not remain empty", err)
	}
}

func TestPhoneVerificationHistoryExportRequiresOriginalWork(t *testing.T) {
	p := NewPhoneWithVerificationHistoryPrivacyExportContributor()
	if position, err := p.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("missing original Work manufactured a phone history cut")
	}
	if out, err := p.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || out != (PrivacyExportFragmentCapture{}) {
		t.Fatal("missing original Work manufactured a phone history fragment")
	}
}

func TestPhoneVerificationHistoryRejectsBrokenNativeChainWithoutPartialData(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	valid := phoneVerificationHistoryRow{IdentifierID: "phone-a", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierVersion: 1, VerificationVersion: 1, State: identity.VerificationVerified, At: at, VerifiedAt: at}
	current := phoneHistoryIdentifier{ID: "phone-a", CanonicalValue: "+12025550123", Version: 1, VerificationVersion: 1, State: identity.VerificationVerified, Verified: true, VerifiedAt: at}
	for _, change := range []func(*phoneVerificationHistoryRow){
		func(r *phoneVerificationHistoryRow) { r.IdentifierVersion = 2 },
		func(r *phoneVerificationHistoryRow) { r.VerificationVersion = 2 },
		func(r *phoneVerificationHistoryRow) { r.CommandID = "not-canonical" },
		func(r *phoneVerificationHistoryRow) { r.State = 0 },
		func(r *phoneVerificationHistoryRow) { r.Removed = true },
		func(r *phoneVerificationHistoryRow) { r.At = time.Time{} },
		func(r *phoneVerificationHistoryRow) { r.At = at.Add(time.Nanosecond) },
		func(r *phoneVerificationHistoryRow) { r.VerifiedAt = at.Add(time.Second) },
	} {
		row := valid
		change(&row)
		if content, err := encodePhoneHistoryExport([]phoneHistoryIdentifier{current}, []phoneVerificationHistoryRow{row}); err == nil || content != nil {
			t.Fatal("malformed or inferred history produced partial portable bytes")
		}
	}
	if content, err := encodePhoneHistoryExport(nil, make([]phoneVerificationHistoryRow, maximumPhoneVerificationHistoryExport+1)); err == nil || content != nil {
		t.Fatal("over-budget verification history was truncated instead of unavailable")
	}
}
