package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyIdentifierExportProjectsOnlyPortableAllowlist(t *testing.T) {
	verifiedAt := time.Date(2026, 12, 1, 13, 14, 15, 123456000, time.FixedZone("synthetic", 3600))
	rows := []privacyIdentifierExportRow{
		{id: "email-a", kind: "email", canonical: "persisted@example.test", display: "Display@example.test", verified: true, primary: true, verifiedAt: pgtype.Timestamptz{Time: verifiedAt, Valid: true}},
		{id: "email-b", kind: "email", canonical: "other@example.test"},
	}
	want := `[{"identifier_id":"email-a","kind":"email","value":"Display@example.test","verified":true,"primary":true,"verified_at":"2026-12-01T12:14:15.123456Z"},{"identifier_id":"email-b","kind":"email","value":"other@example.test","verified":false,"primary":false}]`
	for range 3 {
		content, err := encodePrivacyIdentifierExport(identity.IdentifierEmail, rows)
		if err != nil || string(content) != want {
			t.Fatal("portable projection differs", err)
		}
		var records []map[string]any
		if err := json.Unmarshal(content, &records); err != nil || len(records) != 2 || len(records[0]) != 6 || len(records[1]) != 5 {
			t.Fatal("projection did not retain the exact allowlist", err)
		}
		if strings.Contains(string(content), "persisted@example.test") {
			t.Fatal("canonical value leaked alongside display value")
		}
	}
	if rows[0].display != "Display@example.test" || rows[0].verifiedAt.Time != verifiedAt {
		t.Fatal("projection mutated persisted input")
	}
}

func TestPrivacyIdentifierExportPhonePreservesPersistedValue(t *testing.T) {
	content, err := encodePrivacyIdentifierExport(identity.IdentifierPhone, []privacyIdentifierExportRow{{id: "phone-a", kind: "phone", canonical: "+358401234567"}})
	want := `[{"identifier_id":"phone-a","kind":"phone","value":"+358401234567","verified":false,"primary":false}]`
	if err != nil || string(content) != want {
		t.Fatal("phone was reinterpreted or changed", err)
	}
}

func TestPrivacyIdentifierExportOmitsRevokedVerificationHistory(t *testing.T) {
	content, err := encodePrivacyIdentifierExport(identity.IdentifierEmail, []privacyIdentifierExportRow{{
		id: "email-a", kind: "email", canonical: "synthetic@example.test",
		verifiedAt: pgtype.Timestamptz{Time: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Valid: true},
	}})
	want := `[{"identifier_id":"email-a","kind":"email","value":"synthetic@example.test","verified":false,"primary":false}]`
	if err != nil || string(content) != want {
		t.Fatal("revoked verification history became portable current verification", err)
	}
}

func TestPrivacyIdentifierExportEmptyIsZeroBytesNotInventedData(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		content, err := encodePrivacyIdentifierExport(kind, nil)
		if err != nil || len(content) != 0 {
			t.Fatal("successful empty selection must carry zero bytes", err)
		}
	}
}

func TestPrivacyIdentifierExportRejectsMalformedForeignAndOversizedRows(t *testing.T) {
	valid := privacyIdentifierExportRow{id: "email-a", kind: "email", canonical: "synthetic@example.test"}
	for _, alter := range []func(*privacyIdentifierExportRow){
		func(r *privacyIdentifierExportRow) { r.id = "" },
		func(r *privacyIdentifierExportRow) { r.kind = "phone" },
		func(r *privacyIdentifierExportRow) { r.kind = "provider-subject" },
		func(r *privacyIdentifierExportRow) { r.canonical = "" },
		func(r *privacyIdentifierExportRow) { r.display = "bad\nvalue" },
		func(r *privacyIdentifierExportRow) { r.display = string([]byte{0xff}) },
		func(r *privacyIdentifierExportRow) { r.primary = true },
		func(r *privacyIdentifierExportRow) { r.verified = true },
		func(r *privacyIdentifierExportRow) {
			r.verifiedAt = pgtype.Timestamptz{Valid: true, InfinityModifier: pgtype.Infinity}
		},
		func(r *privacyIdentifierExportRow) { r.verifiedAt = pgtype.Timestamptz{Valid: true} },
	} {
		row := valid
		alter(&row)
		if content, err := encodePrivacyIdentifierExport(identity.IdentifierEmail, []privacyIdentifierExportRow{row}); err == nil || content != nil {
			t.Fatal("invalid or foreign identifier became exportable")
		}
	}
	for _, rows := range [][]privacyIdentifierExportRow{{valid, valid}, {{id: "email-z", kind: "email", canonical: "z@example.test"}, valid}, make([]privacyIdentifierExportRow, 129)} {
		if content, err := encodePrivacyIdentifierExport(identity.IdentifierEmail, rows); err == nil || content != nil {
			t.Fatal("unordered, duplicate or oversized projection became partial data")
		}
	}
	for _, kind := range []identity.IdentifierKind{"", identity.IdentifierUsername, identity.IdentifierProviderSubject} {
		if content, err := encodePrivacyIdentifierExport(kind, nil); err == nil || content != nil {
			t.Fatal("non-owner kind became successful absence")
		}
	}
}

func TestPrivacyIdentifierExportRequiresAuthorizedLiveWork(t *testing.T) {
	for _, contributor := range []privacyIdentifierExportContributor{NewEmailPrivacyExportContributor(), NewPhonePrivacyExportContributor(), {}} {
		if position, err := contributor.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
			t.Fatal("absent Work manufactured a cut")
		}
		if result, err := contributor.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || result != (PrivacyExportFragmentCapture{}) {
			t.Fatal("absent Work manufactured data or not-applicable")
		}
	}
}

func TestPrivacyIdentifierExportUntrackedOriginalWorkDoesNotRead(t *testing.T) {
	w, _, _ := privacyCutFixture(t)
	p := NewEmailPrivacyExportContributor()
	capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
	w.state.privacyAllocation.cutCapture = capture
	w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: false}}
	h := PrivacyExportCutWork{state: &privacyCutInvocation{
		work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: true,
		projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/email", ProjectionID: identity.PrivacyExportStagedSubjectV1},
	}}
	position, err := p.CapturePrivacyExportCut(w.state.ctx, h)
	var invalid identity.InvalidInputError
	if position != 0 || !errors.As(err, &invalid) || invalid.Field != "privacy_identifier_export_tracking" || w.state.sqlStarted {
		t.Fatal("untracked original Work did not fail before reading", err)
	}
	fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{
		access: h, participant: p,
		binding: identity.PrivacyExportContributorBindingV1{
			ContributorID: "identity/email", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1,
			Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 10},
		},
	}}
	result, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment)
	if result != (PrivacyExportFragmentCapture{}) || !errors.As(err, &invalid) || invalid.Field != "privacy_identifier_export_tracking" || w.state.sqlStarted {
		t.Fatal("untracked fragment Work did not fail before reading or staging", err)
	}
}
