package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyOAuthAccountExportProjectsExactPortableAllowlist(t *testing.T) {
	rows := []privacyOAuthAccountExportRow{{id: "account-a", provider: "google"}, {id: "account-b", provider: "custom-provider"}}
	want := `[{"id":"account-a","provider":"google"},{"id":"account-b","provider":"custom-provider"}]`
	for range 3 {
		content, err := encodePrivacyOAuthAccountExport(rows)
		if err != nil || string(content) != want {
			t.Fatal("portable account projection changed persisted IDs, providers or order", err)
		}
		var records []map[string]any
		if err := json.Unmarshal(content, &records); err != nil || len(records) != 2 || len(records[0]) != 2 || len(records[1]) != 2 {
			t.Fatal("account projection did not retain the exact portable allowlist", err)
		}
		content[0] = '!'
	}
	if rows[0] != (privacyOAuthAccountExportRow{id: "account-a", provider: "google"}) || rows[1] != (privacyOAuthAccountExportRow{id: "account-b", provider: "custom-provider"}) {
		t.Fatal("projection mutated persisted input")
	}
}

func TestPrivacyOAuthAccountExportEmptyIsZeroBytes(t *testing.T) {
	for _, rows := range [][]privacyOAuthAccountExportRow{nil, {}} {
		content, err := encodePrivacyOAuthAccountExport(rows)
		if err != nil || len(content) != 0 {
			t.Fatal("empty account selection invented portable data", err)
		}
	}
}

func TestPrivacyOAuthAccountExportPreservesNativeDirectoryIDBoundary(t *testing.T) {
	row := privacyOAuthAccountExportRow{id: strings.Repeat("a", 128), provider: strings.Repeat("p", 128)}
	content, err := encodePrivacyOAuthAccountExport([]privacyOAuthAccountExportRow{row})
	if err != nil {
		t.Fatal("valid native account ID or provider was rejected", err)
	}
	var records []struct{ ID, Provider string }
	if err := json.Unmarshal(content, &records); err != nil || len(records) != 1 || records[0].ID != row.id || records[0].Provider != row.provider {
		t.Fatal("native directory values were truncated or reinterpreted", err)
	}
}

func TestPrivacyOAuthAccountExportRejectsMalformedAndUnorderedRows(t *testing.T) {
	valid := privacyOAuthAccountExportRow{id: "account-a", provider: "google"}
	for name, alter := range map[string]func(*privacyOAuthAccountExportRow){
		"empty ID":           func(r *privacyOAuthAccountExportRow) { r.id = "" },
		"oversized ID":       func(r *privacyOAuthAccountExportRow) { r.id = strings.Repeat("a", 129) },
		"invalid UTF-8 ID":   func(r *privacyOAuthAccountExportRow) { r.id = string([]byte{0xff}) },
		"control ID":         func(r *privacyOAuthAccountExportRow) { r.id = "bad\nID" },
		"empty provider":     func(r *privacyOAuthAccountExportRow) { r.provider = "" },
		"oversized provider": func(r *privacyOAuthAccountExportRow) { r.provider = strings.Repeat("p", 129) },
		"invalid provider":   func(r *privacyOAuthAccountExportRow) { r.provider = string([]byte{0xff}) },
		"control provider":   func(r *privacyOAuthAccountExportRow) { r.provider = "bad\nprovider" },
	} {
		t.Run(name, func(t *testing.T) {
			row := valid
			alter(&row)
			content, err := encodePrivacyOAuthAccountExport([]privacyOAuthAccountExportRow{row})
			var unavailable identity.UnavailableError
			if content != nil || !errors.As(err, &unavailable) {
				t.Fatal("invalid account metadata became portable data", err)
			}
		})
	}
	for _, rows := range [][]privacyOAuthAccountExportRow{{valid, valid}, {{id: "account-z", provider: "google"}, valid}} {
		content, err := encodePrivacyOAuthAccountExport(rows)
		var unavailable identity.UnavailableError
		if content != nil || !errors.As(err, &unavailable) {
			t.Fatal("duplicate or unordered accounts became portable data", err)
		}
	}
}

func TestPrivacyOAuthAccountExportRejectsOverflowWithoutPartialData(t *testing.T) {
	rows := make([]privacyOAuthAccountExportRow, 101)
	for i := range rows {
		rows[i] = privacyOAuthAccountExportRow{id: fmt.Sprintf("account-%03d", i), provider: "google"}
	}
	content, err := encodePrivacyOAuthAccountExport(rows[:100])
	var records []map[string]any
	if err != nil || json.Unmarshal(content, &records) != nil || len(records) != 100 {
		t.Fatal("complete maximum-sized native account selection was rejected", err)
	}
	content, err = encodePrivacyOAuthAccountExport(rows)
	var unavailable identity.UnavailableError
	if content != nil || !errors.As(err, &unavailable) {
		t.Fatal("overflow became a partial portable account selection", err)
	}
}

func TestPrivacyOAuthAccountExportRequiresAuthorizedLiveWork(t *testing.T) {
	p := NewOAuthAccountPrivacyExportContributor()
	if position, err := p.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("absent Work manufactured an OAuth account cut")
	}
	if result, err := p.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || result != (PrivacyExportFragmentCapture{}) {
		t.Fatal("absent Work manufactured data or not-applicable")
	}
}

func TestPrivacyOAuthAccountExportUntrackedOriginalWorkDoesNotRead(t *testing.T) {
	w, h := privacyOAuthAccountCutFixture(t)
	p := NewOAuthAccountPrivacyExportContributor()
	w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: false}}
	position, err := p.CapturePrivacyExportCut(w.state.ctx, h)
	var invalid identity.InvalidInputError
	if position != 0 || !errors.As(err, &invalid) || invalid.Field != "privacy_identifier_export_tracking" || w.state.sqlStarted {
		t.Fatal("untracked original Work did not fail before reading", err)
	}
	fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: h, participant: p, binding: privacyOAuthAccountTestBinding()}}
	result, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment)
	if result != (PrivacyExportFragmentCapture{}) || !errors.As(err, &invalid) || invalid.Field != "privacy_identifier_export_tracking" || w.state.sqlStarted {
		t.Fatal("untracked fragment Work did not fail before reading or staging", err)
	}
}

func TestPrivacyOAuthAccountExportRejectsForeignAndUnsupportedSelectionsBeforeRead(t *testing.T) {
	for _, projection := range []identity.PrivacyExportProjectionSpecV1{
		{ContributorID: "sso", ProjectionID: identity.PrivacyExportStagedSubjectV1},
		{ContributorID: "identity/oauth", ProjectionID: identity.PrivacyExportSubjectJournalV1},
	} {
		w, h := privacyOAuthAccountCutFixture(t)
		h.state.projection = projection
		if position, err := NewOAuthAccountPrivacyExportContributor().CapturePrivacyExportCut(w.state.ctx, h); err == nil || position != 0 || w.state.sqlStarted {
			t.Fatal("foreign or unsupported selection read OAuth accounts", err)
		}
	}
	for _, alter := range []func(*identity.PrivacyExportContributorBindingV1){
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContributorID = "sso" },
		func(b *identity.PrivacyExportContributorBindingV1) {
			b.ProjectionID = identity.PrivacyExportSubjectJournalV1
		},
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContractMajor = 2 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContractMinor = 1 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Major = 2 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Minor = 1 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Position = 0 },
	} {
		w, h := privacyOAuthAccountCutFixture(t)
		p := NewOAuthAccountPrivacyExportContributor()
		binding := privacyOAuthAccountTestBinding()
		alter(&binding)
		fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: h, participant: p, binding: binding}}
		if result, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment); err == nil || result != (PrivacyExportFragmentCapture{}) || w.state.sqlStarted {
			t.Fatal("foreign or unsupported binding read OAuth accounts or staged bytes", err)
		}
	}
}

func privacyOAuthAccountTestBinding() identity.PrivacyExportContributorBindingV1 {
	return identity.PrivacyExportContributorBindingV1{ContributorID: "identity/oauth", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 10}}
}

func privacyOAuthAccountCutFixture(t *testing.T) (Work, PrivacyExportCutWork) {
	t.Helper()
	w, _, _ := privacyCutFixture(t)
	p := NewOAuthAccountPrivacyExportContributor()
	capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
	w.state.privacyAllocation.cutCapture = capture
	w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
	return w, PrivacyExportCutWork{state: &privacyCutInvocation{
		work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: true,
		projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/oauth", ProjectionID: identity.PrivacyExportStagedSubjectV1},
	}}
}
