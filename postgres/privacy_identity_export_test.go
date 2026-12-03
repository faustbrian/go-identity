package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyIdentityExportProjectsExactPortableAllowlist(t *testing.T) {
	name := "  Example \"person\" 日本語  "
	subject := identity.UserID("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	rows := []privacyIdentityExportRow{{id: string(subject), status: "active", name: &name}}
	want := `[{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","status":"active","name":"  Example \"person\" 日本語  "}]`
	for range 3 {
		content, err := encodePrivacyIdentityExport(subject, rows)
		if err != nil || string(content) != want {
			t.Fatal("portable projection changed the original ID, status, name or field order", err)
		}
		var records []map[string]any
		if err := json.Unmarshal(content, &records); err != nil || len(records) != 1 || len(records[0]) != 3 || records[0]["id"] != string(subject) || records[0]["status"] != "active" || records[0]["name"] != name {
			t.Fatal("projection did not retain the exact portable allowlist", err)
		}
	}
	if *rows[0].name != name || rows[0].id != string(subject) {
		t.Fatal("projection mutated persisted input")
	}
}

func TestPrivacyIdentityExportOptionalNameDoesNotRemoveIdentity(t *testing.T) {
	empty := ""
	for _, name := range []*string{nil, &empty} {
		content, err := encodePrivacyIdentityExport("opaque-user", []privacyIdentityExportRow{{id: "opaque-user", status: "active", name: name}})
		if err != nil || string(content) != `[{"id":"opaque-user","status":"active"}]` {
			t.Fatal("absent or empty profile name removed the mandatory identity or invented data", err)
		}
	}
}

func TestPrivacyIdentityExportPreservesNativeNameByteBoundary(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 256), strings.Repeat("é", 128), "line\nname\twith control\u0001"} {
		content, err := encodePrivacyIdentityExport("opaque-user", []privacyIdentityExportRow{{id: "opaque-user", status: "active", name: &name}})
		if err != nil {
			t.Fatal("valid native profile name was rejected", err)
		}
		var records []struct{ Name string }
		if err := json.Unmarshal(content, &records); err != nil || len(records) != 1 || records[0].Name != name {
			t.Fatal("valid native profile name was normalized, truncated or changed", err)
		}
	}
}

func TestPrivacyIdentityExportRejectsMalformedForeignAndNonActiveRows(t *testing.T) {
	valid := privacyIdentityExportRow{id: "opaque-user", status: "active"}
	for name, alter := range map[string]func(*privacyIdentityExportRow){
		"empty ID":                 func(r *privacyIdentityExportRow) { r.id = "" },
		"foreign ID":               func(r *privacyIdentityExportRow) { r.id = "another-user" },
		"invalid UTF-8 ID":         func(r *privacyIdentityExportRow) { r.id = string([]byte{0xff}) },
		"empty status":             func(r *privacyIdentityExportRow) { r.status = "" },
		"suspended":                func(r *privacyIdentityExportRow) { r.status = "suspended" },
		"banned":                   func(r *privacyIdentityExportRow) { r.status = "banned" },
		"anonymized":               func(r *privacyIdentityExportRow) { r.status = "anonymized" },
		"deleted":                  func(r *privacyIdentityExportRow) { r.status = "deleted" },
		"unknown status":           func(r *privacyIdentityExportRow) { r.status = "unknown" },
		"oversized name":           func(r *privacyIdentityExportRow) { name := strings.Repeat("a", 257); r.name = &name },
		"oversized multibyte name": func(r *privacyIdentityExportRow) { name := strings.Repeat("é", 129); r.name = &name },
		"invalid UTF-8 name":       func(r *privacyIdentityExportRow) { name := string([]byte{0xff}); r.name = &name },
	} {
		t.Run(name, func(t *testing.T) {
			row := valid
			alter(&row)
			content, err := encodePrivacyIdentityExport("opaque-user", []privacyIdentityExportRow{row})
			var unavailable identity.UnavailableError
			if content != nil || !errors.As(err, &unavailable) {
				t.Fatal("invalid or foreign identity became portable data", err)
			}
		})
	}
	for _, rows := range [][]privacyIdentityExportRow{nil, {}, {valid, valid}} {
		content, err := encodePrivacyIdentityExport("opaque-user", rows)
		var unavailable identity.UnavailableError
		if content != nil || !errors.As(err, &unavailable) {
			t.Fatal("missing or duplicate mandatory identity became data or successful absence", err)
		}
	}
}

func TestPrivacyIdentityExportRequiresAuthorizedLiveWork(t *testing.T) {
	p := NewIdentityPrivacyExportContributor()
	if position, err := p.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("absent Work manufactured a cut")
	}
	if result, err := p.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || result != (PrivacyExportFragmentCapture{}) {
		t.Fatal("absent Work manufactured data or not-applicable")
	}
}

func TestPrivacyIdentityExportUntrackedOriginalWorkDoesNotRead(t *testing.T) {
	w, h := privacyIdentityCutFixture(t)
	p := NewIdentityPrivacyExportContributor()
	w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: false}}
	position, err := p.CapturePrivacyExportCut(w.state.ctx, h)
	var invalid identity.InvalidInputError
	if position != 0 || !errors.As(err, &invalid) || invalid.Field != "privacy_identifier_export_tracking" || w.state.sqlStarted {
		t.Fatal("untracked original Work did not fail before reading", err)
	}
	fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{
		access: h, participant: p,
		binding: identity.PrivacyExportContributorBindingV1{
			ContributorID: "identity", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1,
			Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 10},
		},
	}}
	result, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment)
	if result != (PrivacyExportFragmentCapture{}) || !errors.As(err, &invalid) || invalid.Field != "privacy_identifier_export_tracking" || w.state.sqlStarted {
		t.Fatal("untracked fragment Work did not fail before reading or staging", err)
	}
}

func TestPrivacyIdentityExportRejectsForeignAndUnsupportedSelectionsBeforeRead(t *testing.T) {
	for _, projection := range []identity.PrivacyExportProjectionSpecV1{
		{ContributorID: "identity/email", ProjectionID: identity.PrivacyExportStagedSubjectV1},
		{ContributorID: "identity", ProjectionID: identity.PrivacyExportSubjectJournalV1},
	} {
		w, h := privacyIdentityCutFixture(t)
		h.state.projection = projection
		if position, err := NewIdentityPrivacyExportContributor().CapturePrivacyExportCut(w.state.ctx, h); err == nil || position != 0 || w.state.sqlStarted {
			t.Fatal("foreign or unsupported selection read native identity", err)
		}
	}
	for _, alter := range []func(*identity.PrivacyExportContributorBindingV1){
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContributorID = "identity/email" },
		func(b *identity.PrivacyExportContributorBindingV1) {
			b.ProjectionID = identity.PrivacyExportSubjectJournalV1
		},
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContractMajor = 2 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContractMinor = 1 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Major = 2 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Minor = 1 },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Position = 0 },
	} {
		w, h := privacyIdentityCutFixture(t)
		p := NewIdentityPrivacyExportContributor()
		binding := identity.PrivacyExportContributorBindingV1{ContributorID: "identity", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 10}}
		alter(&binding)
		fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: h, participant: p, binding: binding}}
		if result, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment); err == nil || result != (PrivacyExportFragmentCapture{}) || w.state.sqlStarted {
			t.Fatal("foreign or unsupported binding read native identity or staged bytes", err)
		}
	}
}

func privacyIdentityCutFixture(t *testing.T) (Work, PrivacyExportCutWork) {
	t.Helper()
	w, _, _ := privacyCutFixture(t)
	p := NewIdentityPrivacyExportContributor()
	capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
	w.state.privacyAllocation.cutCapture = capture
	w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
	return w, PrivacyExportCutWork{state: &privacyCutInvocation{
		work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: true,
		projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity", ProjectionID: identity.PrivacyExportStagedSubjectV1},
	}}
}
