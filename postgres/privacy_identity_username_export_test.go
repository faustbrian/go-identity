package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyIdentityUsernameExportCombinesCanonicalProfileAndCurrentUsername(t *testing.T) {
	name := "  Example 日本語  "
	profile := []privacyIdentityExportRow{{id: "opaque-user", status: "active", name: &name}}
	rows := []privacyIdentifierExportRow{{id: "username-id", kind: "username", canonical: "successor", display: "Successor"}}
	content, err := encodePrivacyIdentityUsernameExport("opaque-user", profile, rows)
	want := `[{"id":"opaque-user","status":"active","name":"  Example 日本語  "},{"identifier_id":"username-id","kind":"username","value":"Successor","verified":false,"primary":false}]`
	if err != nil || string(content) != want {
		t.Fatal("combined fragment lost canonical profile, current display or exact V1 allowlist", err)
	}
	var records []map[string]any
	if err := json.Unmarshal(content, &records); err != nil || len(records) != 2 || len(records[0]) != 3 || len(records[1]) != 5 {
		t.Fatal("unexpected portable records or internal fields", err)
	}
	profileOnly, err := encodePrivacyIdentityUsernameExport("opaque-user", profile, nil)
	legacy, legacyErr := encodePrivacyIdentityExport("opaque-user", profile)
	if err != nil || legacyErr != nil || string(profileOnly) != string(legacy) {
		t.Fatal("optional absent username changed mandatory profile", err, legacyErr)
	}
	rows[0].display = ""
	rows[0].verified, rows[0].primary = true, true
	rows[0].verifiedAt = pgtype.Timestamptz{Time: time.Date(2026, 12, 1, 10, 0, 0, 0, time.FixedZone("offset", 3600)), Valid: true}
	content, err = encodePrivacyIdentityUsernameExport("opaque-user", profile, rows)
	if err != nil || !strings.Contains(string(content), `"value":"successor","verified":true,"primary":true,"verified_at":"2026-12-01T09:00:00Z"`) {
		t.Fatal("canonical fallback or persisted verification lost", err)
	}
	rows[0].verified, rows[0].primary = false, false
	content, err = encodePrivacyIdentityUsernameExport("opaque-user", profile, rows)
	if err != nil || strings.Contains(string(content), "verified_at") || !strings.Contains(string(content), `"verified":false,"primary":false`) {
		t.Fatal("revoked username exposed historical time as current verification", err)
	}
}

func TestPrivacyIdentityUsernameExportRejectsMalformedRowsWithoutPartialProfile(t *testing.T) {
	profile := []privacyIdentityExportRow{{id: "opaque-user", status: "active"}}
	valid := privacyIdentifierExportRow{id: "username-id", kind: "username", canonical: "successor"}
	for name, alter := range map[string]func(*privacyIdentifierExportRow){
		"absent id":                 func(r *privacyIdentifierExportRow) { r.id = "" },
		"foreign kind":              func(r *privacyIdentifierExportRow) { r.kind = "email" },
		"empty value":               func(r *privacyIdentifierExportRow) { r.canonical = "" },
		"oversized value":           func(r *privacyIdentifierExportRow) { r.canonical = strings.Repeat("a", 513) },
		"control display":           func(r *privacyIdentifierExportRow) { r.display = "hidden\nvalue" },
		"invalid UTF8":              func(r *privacyIdentifierExportRow) { r.canonical = string([]byte{0xff}) },
		"unverified primary":        func(r *privacyIdentifierExportRow) { r.primary = true },
		"missing verification time": func(r *privacyIdentifierExportRow) { r.verified = true },
		"nonfinite time": func(r *privacyIdentifierExportRow) {
			r.verifiedAt = pgtype.Timestamptz{Valid: true, InfinityModifier: pgtype.Infinity}
		},
		"submicrosecond time": func(r *privacyIdentifierExportRow) {
			r.verifiedAt = pgtype.Timestamptz{Valid: true, Time: time.Date(2026, 1, 1, 0, 0, 0, 1, time.UTC)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			row := valid
			alter(&row)
			content, err := encodePrivacyIdentityUsernameExport("opaque-user", profile, []privacyIdentifierExportRow{row})
			var unavailable identity.UnavailableError
			if content != nil || !errors.As(err, &unavailable) {
				t.Fatal("malformed username became a successful partial profile", err)
			}
		})
	}
	for _, rows := range [][]privacyIdentifierExportRow{{valid, valid}, {{id: "z", kind: "username", canonical: "z"}, valid}, make([]privacyIdentifierExportRow, 129)} {
		if content, err := encodePrivacyIdentityUsernameExport("opaque-user", profile, rows); err == nil || content != nil {
			t.Fatal("duplicate, unordered or over-cap username rows were truncated")
		}
	}
	for _, rows := range [][]privacyIdentityExportRow{nil, {{id: "foreign-user", status: "active"}}, {{id: "opaque-user", status: "deleted"}}} {
		if content, err := encodePrivacyIdentityUsernameExport("opaque-user", rows, []privacyIdentifierExportRow{valid}); err == nil || content != nil {
			t.Fatal("missing, foreign or nonactive profile became username-only data")
		}
	}
	bounded := make([]privacyIdentifierExportRow, 128)
	for i := range bounded {
		bounded[i] = privacyIdentifierExportRow{id: fmt.Sprintf("name-%03d", i), kind: "username", canonical: fmt.Sprintf("value-%03d", i)}
	}
	if content, err := encodePrivacyIdentityUsernameExport("opaque-user", profile, bounded); err != nil || len(content) == 0 {
		t.Fatal("exact native partition bound rejected", err)
	}
}

func TestPrivacyIdentityUsernameExportRequiresOwnTrackedWork(t *testing.T) {
	p := NewIdentityWithUsernamePrivacyExportContributor()
	if position, err := p.CapturePrivacyExportCut(context.Background(), PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("zero Work manufactured a cut")
	}
	if result, err := p.CapturePrivacyExportFragment(context.Background(), PrivacyExportFragmentWork{}); err == nil || result != (PrivacyExportFragmentCapture{}) {
		t.Fatal("zero Work manufactured data")
	}
	for _, mode := range []string{"untracked", "foreign selection", "legacy participant", "foreign binding", "unsupported contract", "missing checkpoint"} {
		t.Run(mode, func(t *testing.T) {
			w, h := privacyIdentityCutFixture(t)
			h.state.participant = p
			binding := identity.PrivacyExportContributorBindingV1{ContributorID: "identity", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 1}}
			switch mode {
			case "untracked":
				w.state.execution.coordinator.trackLifecyclePositions = false
			case "foreign selection":
				h.state.projection.ContributorID = "identity/email"
			case "legacy participant":
				h.state.participant = NewIdentityPrivacyExportContributor()
			case "foreign binding":
				binding.ContributorID = "identity/phone"
			case "unsupported contract":
				binding.ContractMinor = 1
			case "missing checkpoint":
				binding.Checkpoint.Position = 0
			}
			fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: h, participant: p, binding: binding}}
			if result, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment); err == nil || result != (PrivacyExportFragmentCapture{}) || w.state.sqlStarted {
				t.Fatal("untracked, foreign or unsupported Work read or staged data", err)
			}
		})
	}
}
