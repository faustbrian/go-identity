package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func teamSelectionObservationSource(t testing.TB, tenant identity.TenantID, id string) session.Session {
	t.Helper()
	spec, err := testSession(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	spec.TenantID, spec.SessionID = tenant, id
	spec.Version, spec.FamilyVersion = 2, 3
	spec.IssuedAt, spec.LastActivityAt = now, now
	spec.Lookup = session.TokenDigest{KeyVersion: 1, Sum: sha256.Sum256([]byte("team-read:" + string(tenant) + ":" + id))}
	spec.Authentication.Proof.Tenant = string(tenant)
	spec.Authentication.Proof.IssuedAt = now.Add(-time.Minute)
	spec.Authentication.Proof.ExpiresAt = now.Add(time.Minute)
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: spec.Version}
	vector.SessionFamily = session.AuthorityBinding{ScopeKey: keys.Family, Version: spec.FamilyVersion}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	return original
}

func TestTeamSelectionObservationDecodesCurrentAndHistoricalPreferences(t *testing.T) {
	original, _ := teamSelectionObservationSource(t, "tenant-a", "session-a").Bindings()
	text := func(value string) *string { return &value }
	none := session.ActiveTeamSelection{TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: session.SessionVersion(original.Version)}
	selected := none
	selected.OrganizationID, selected.TeamID = "org-a", "team-a"
	for _, test := range []struct {
		name string
		row  storedTeamSelectionPreference
		want TeamSelectionObservation
	}{
		{"absent", storedTeamSelectionPreference{}, TeamSelectionObservation{Selection: none}},
		{"selected", storedTeamSelectionPreference{text("2"), text("7"), text("org-a"), text("team-a")}, TeamSelectionObservation{PreferenceVersion: 7, Selection: selected}},
		{"explicit none", storedTeamSelectionPreference{text("2"), text("8"), nil, nil}, TeamSelectionObservation{PreferenceVersion: 8, Selection: none}},
		{"former generation", storedTeamSelectionPreference{text("1"), text("9"), text("old-org"), text("old-team")}, TeamSelectionObservation{PreferenceVersion: 9, Selection: none}},
		{"terminal retained revision", storedTeamSelectionPreference{text("2"), text(strconv.FormatUint(math.MaxUint64, 10)), nil, nil}, TeamSelectionObservation{PreferenceVersion: math.MaxUint64, Selection: none}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.row.decode(original)
			if err != nil || got != test.want {
				t.Fatal("stored preference changed scope, selection or retained revision", err)
			}
		})
	}
}

func TestTeamSelectionObservationDeniesMalformedStoredPreferences(t *testing.T) {
	original, _ := teamSelectionObservationSource(t, "tenant-a", "session-a").Bindings()
	text := func(value string) *string { return &value }
	for _, test := range []struct {
		name string
		row  storedTeamSelectionPreference
	}{
		{"missing generation", storedTeamSelectionPreference{nil, text("1"), nil, nil}},
		{"missing revision", storedTeamSelectionPreference{text("2"), nil, nil, nil}},
		{"missing organization", storedTeamSelectionPreference{text("2"), text("1"), nil, text("team-a")}},
		{"missing team", storedTeamSelectionPreference{text("2"), text("1"), text("org-a"), nil}},
		{"orphan dimensions", storedTeamSelectionPreference{nil, nil, text("org-a"), text("team-a")}},
		{"future generation", storedTeamSelectionPreference{text("3"), text("1"), text("org-a"), text("team-a")}},
		{"zero generation", storedTeamSelectionPreference{text("0"), text("1"), nil, nil}},
		{"zero revision", storedTeamSelectionPreference{text("2"), text("0"), nil, nil}},
		{"overflow revision", storedTeamSelectionPreference{text("2"), text("18446744073709551616"), nil, nil}},
		{"fractional generation", storedTeamSelectionPreference{text("1.5"), text("1"), nil, nil}},
		{"noncanonical revision", storedTeamSelectionPreference{text("2"), text("01"), nil, nil}},
		{"empty dimension", storedTeamSelectionPreference{text("2"), text("1"), text("org-a"), text("")}},
		{"invalid historical dimension", storedTeamSelectionPreference{text("1"), text("1"), text("old-org"), text("old team")}},
		{"different current organization", storedTeamSelectionPreference{text("2"), text("1"), text("other-org"), text("team-a")}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var unavailable identity.UnavailableError
			if got, err := test.row.decode(original); !errors.As(err, &unavailable) || got != (TeamSelectionObservation{}) {
				t.Fatal("malformed preference disclosed IDs, retained revision or a non-redacted error", err)
			}
		})
	}
}

func TestReadTeamSelectionRejectsInvalidInputs(t *testing.T) {
	original := teamSelectionObservationSource(t, "tenant-a", "session-a")
	_, anonymous := anonymousSessionMappingFixture(t)
	for _, test := range []struct {
		name     string
		reader   *Repository
		ctx      context.Context
		original session.Session
	}{
		{"nil reader", nil, context.Background(), original},
		{"zero reader", &Repository{}, context.Background(), original},
		{"nil context", &Repository{}, nil, original},
		{"zero original", &Repository{}, context.Background(), session.Session{}},
		{"anonymous original", &Repository{}, context.Background(), anonymous},
	} {
		t.Run(test.name, func(t *testing.T) {
			var invalid identity.InvalidInputError
			if got, err := test.reader.ReadTeamSelection(test.ctx, test.original); !errors.As(err, &invalid) || got != (TeamSelectionObservation{}) {
				t.Fatal("invalid read returned data or an untyped error", err)
			}
		})
	}
}
