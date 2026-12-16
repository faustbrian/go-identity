package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func privacySSOPortableProvider(protocol string) string {
	return "sso." + protocol + ".v1." + strings.Repeat("a", 64)
}

func TestPrivacySSOAccountExportPreservesOnlyPortableOwnedAccounts(t *testing.T) {
	rows := []privacySSOAccountExportRow{
		{id: "account-a", provider: privacySSOPortableProvider("oidc"), associations: 2, sso: true},
		{id: "account-b", provider: privacySSOPortableProvider("oauth2"), associations: 1, sso: true},
		{id: "account-c", provider: privacySSOPortableProvider("saml"), associations: 1, sso: true},
		{id: "account-d", provider: privacySSOPortableProvider("oidc"), associations: 1, oauth: true},
	}
	want := fmt.Sprintf(`[{"id":"account-a","provider":%q},{"id":"account-b","provider":%q},{"id":"account-c","provider":%q}]`, rows[0].provider, rows[1].provider, rows[2].provider)
	for range 3 {
		content, err := encodePrivacySSOAccountExport(rows)
		if err != nil || string(content) != want {
			t.Fatal("SSO export lost persisted opaque IDs, native namespaces or exclusive credential ownership", err)
		}
		content[0] = '!'
	}
}

func TestPrivacySSOAccountExportEmptyRequiresClassifiedAbsence(t *testing.T) {
	for _, rows := range [][]privacySSOAccountExportRow{nil, {}, {{id: "social", provider: "google", associations: 1, oauth: true}}} {
		content, err := encodePrivacySSOAccountExport(rows)
		if err != nil || len(content) != 0 {
			t.Fatal("qualified empty SSO selection manufactured data", err)
		}
	}
	valid := privacySSOAccountExportRow{id: "account", provider: privacySSOPortableProvider("oidc"), associations: 1, sso: true}
	for name, edit := range map[string]func(*privacySSOAccountExportRow){
		"unassociated reserved legacy": func(r *privacySSOAccountExportRow) { r.associations, r.sso = 0, false },
		"unknown owner":                func(r *privacySSOAccountExportRow) { r.sso, r.unsupported = false, true },
		"mixed owners":                 func(r *privacySSOAccountExportRow) { r.oauth = true },
		"wrong kind":                   func(r *privacySSOAccountExportRow) { r.unsupported = true },
		"ownership missing":            func(r *privacySSOAccountExportRow) { r.sso = false },
		"too many methods":             func(r *privacySSOAccountExportRow) { r.associations = 129 },
		"raw provider name":            func(r *privacySSOAccountExportRow) { r.provider = "private-org/provider" },
		"uppercase hash":               func(r *privacySSOAccountExportRow) { r.provider = "sso.oidc.v1." + strings.Repeat("A", 64) },
		"other protocol":               func(r *privacySSOAccountExportRow) { r.provider = privacySSOPortableProvider("unknown") },
		"short hash":                   func(r *privacySSOAccountExportRow) { r.provider = "sso.saml.v1.a" },
		"malformed ID":                 func(r *privacySSOAccountExportRow) { r.id = "bad\nID" },
	} {
		t.Run(name, func(t *testing.T) {
			row := valid
			edit(&row)
			if content, err := encodePrivacySSOAccountExport([]privacySSOAccountExportRow{row}); err == nil || content != nil {
				t.Fatal("unproved or private account state became SSO data or authoritative absence")
			}
		})
	}
}

func TestPrivacySSOAccountExportAllowsNativeDataOnlySibling(t *testing.T) {
	dataOnly := privacySSOAccountExportRow{id: "data-only", provider: "data-provider"}
	sso := privacySSOAccountExportRow{id: "enterprise", provider: privacySSOPortableProvider("oidc"), associations: 1, sso: true}
	content, err := encodePrivacySSOAccountExport([]privacySSOAccountExportRow{dataOnly, sso})
	want := fmt.Sprintf(`[{"id":"enterprise","provider":%q}]`, sso.provider)
	if err != nil || string(content) != want {
		t.Fatal("legitimate data-only sibling denied or entered the SSO projection", err)
	}
	if content, err := encodePrivacySSOAccountExport([]privacySSOAccountExportRow{dataOnly}); err != nil || len(content) != 0 {
		t.Fatal("native data-only partition could not prove empty SSO selection", err)
	}
}

func TestPrivacySSOAccountExportRejectsIncompletePartition(t *testing.T) {
	rows := make([]privacySSOAccountExportRow, 101)
	for i := range rows {
		rows[i] = privacySSOAccountExportRow{id: fmt.Sprintf("account-%03d", i), provider: privacySSOPortableProvider("oidc"), associations: 1, sso: true}
	}
	if content, err := encodePrivacySSOAccountExport(rows[:100]); err != nil || len(content) == 0 {
		t.Fatal("complete maximum native partition rejected", err)
	}
	for _, invalid := range [][]privacySSOAccountExportRow{rows, {rows[0], rows[0]}, {rows[1], rows[0]}} {
		if content, err := encodePrivacySSOAccountExport(invalid); err == nil || content != nil {
			t.Fatal("partial or unordered partition became portable SSO output")
		}
	}
}

func privacySSOAccountCutFixture(t *testing.T) (Work, PrivacyExportCutWork) {
	t.Helper()
	w, h := privacyOAuthAccountCutFixture(t)
	p := NewSSOAccountPrivacyExportContributor()
	h.state.participant = p
	h.state.projection.ContributorID = "sso"
	return w, h
}

func TestPrivacySSOAccountExportRequiresOriginalTrackedSubjectWork(t *testing.T) {
	p := NewSSOAccountPrivacyExportContributor()
	if position, err := p.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("absent Work manufactured an SSO cut")
	}
	if capture, err := p.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || capture != (PrivacyExportFragmentCapture{}) {
		t.Fatal("absent Work manufactured SSO data or absence")
	}
	for _, owner := range []string{"sso", "identity/oauth"} {
		w, h := privacySSOAccountCutFixture(t)
		h.state.projection.ContributorID = owner
		w.state.execution.coordinator.trackLifecyclePositions = false
		if position, err := p.CapturePrivacyExportCut(w.state.ctx, h); err == nil || position != 0 || w.state.sqlStarted {
			t.Fatal("untracked or foreign cut read current SSO accounts")
		}
	}
	for _, edit := range []func(*identity.PrivacyExportContributorBindingV1){
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContributorID = "identity/oauth" },
		func(b *identity.PrivacyExportContributorBindingV1) {
			b.ProjectionID = identity.PrivacyExportSubjectJournalV1
		},
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContractMajor++ },
		func(b *identity.PrivacyExportContributorBindingV1) { b.ContractMinor++ },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Major++ },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Minor++ },
		func(b *identity.PrivacyExportContributorBindingV1) { b.Checkpoint.Position = 0 },
	} {
		w, h := privacySSOAccountCutFixture(t)
		binding := privacyOAuthAccountTestBinding()
		binding.ContributorID = "sso"
		edit(&binding)
		handle := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: h, participant: p, binding: binding}}
		if result, err := p.CapturePrivacyExportFragment(w.state.ctx, handle); err == nil || result != (PrivacyExportFragmentCapture{}) || w.state.sqlStarted {
			t.Fatal("foreign binding read current SSO accounts or staged data")
		}
	}
}
