//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

type teamSelectionObservationFixture struct {
	ctx        context.Context
	pool       *database.Pool
	repository *Repository
	original   session.Session
	sibling    session.Session
	other      session.Session
}

func teamSelectionObservationDatabase(t *testing.T) teamSelectionObservationFixture {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (TeamSelectionMigrationSource{Schema: "session_store", Version: 160}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	repository, err := NewRepository(pool, Config{Schema: "session_store", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	fixture := teamSelectionObservationFixture{
		ctx: ctx, pool: pool, repository: repository,
		original: teamSelectionObservationSource(t, "tenant-a", "session-a"),
		sibling:  teamSelectionObservationSource(t, "tenant-a", "session-b"),
		other:    teamSelectionObservationSource(t, "tenant-b", "session-a"),
	}
	// These are complete structural native records, not issued credentials or
	// proof of the caller's authentication, authority or organization membership.
	for _, original := range []session.Session{fixture.original, fixture.sibling, fixture.other} {
		spec, err := original.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		payload, expiry, err := encodeRecord(original)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, string(spec.TenantID), string(spec.UserID)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at)
 VALUES($1,$2,$3,$4::numeric,'active',$5) ON CONFLICT DO NOTHING`, string(spec.TenantID), spec.FamilyID,
			string(spec.UserID), strconv.FormatUint(spec.FamilyVersion, 10), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,'active',$7,$8,$9,$10::jsonb)`,
			string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID,
			strconv.FormatUint(spec.Version, 10), strconv.FormatUint(spec.FamilyVersion, 10),
			int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, string(payload)); err != nil {
			t.Fatal(err)
		}
	}
	return fixture
}

func (f teamSelectionObservationFixture) snapshot(t *testing.T) string {
	t.Helper()
	var result string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,session_id) FROM session_store.sessions s),
 'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY tenant_id,family_id) FROM session_store.families f),
 'preferences',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,session_id) FROM session_store.team_selections p))::text`).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (f teamSelectionObservationFixture) putPreference(t *testing.T, original session.Session, generation, revision uint64, organizationID, teamID string) {
	t.Helper()
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var organization, team any
	if organizationID != "" || teamID != "" {
		organization, team = organizationID, teamID
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.team_selections
 (tenant_id,session_id,session_version,preference_version,organization_id,team_id)
 VALUES($1,$2,$3::numeric,$4::numeric,$5,$6)
 ON CONFLICT(tenant_id,session_id) DO UPDATE SET session_version=EXCLUDED.session_version,
 preference_version=EXCLUDED.preference_version,organization_id=EXCLUDED.organization_id,team_id=EXCLUDED.team_id`,
		string(spec.TenantID), spec.SessionID, strconv.FormatUint(generation, 10), strconv.FormatUint(revision, 10), organization, team); err != nil {
		t.Fatal(err)
	}
}

func (f teamSelectionObservationFixture) replaceOriginal(t *testing.T, original session.Session) {
	t.Helper()
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err := encodeRecord(original)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.sessions
 SET version=$3::numeric,record=$4::jsonb,expires_at=$5,state='active'
 WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID,
		strconv.FormatUint(spec.Version, 10), string(payload), expiry); err != nil {
		t.Fatal(err)
	}
}

func TestReadTeamSelectionPreservesExactScopeAndHistoricalRevision(t *testing.T) {
	f := teamSelectionObservationDatabase(t)
	assertRead := func(original session.Session, revision uint64, team string) {
		t.Helper()
		spec, _ := original.Bindings()
		want := TeamSelectionObservation{PreferenceVersion: revision, Selection: session.ActiveTeamSelection{
			TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version),
		}}
		if team != "" {
			want.Selection.OrganizationID, want.Selection.TeamID = "org-a", team
		}
		before := f.snapshot(t)
		for range 2 {
			if got, err := f.repository.ReadTeamSelection(f.ctx, original); err != nil || got != want {
				t.Fatal("native read changed the current scope, preference or retained revision", err)
			}
		}
		if f.snapshot(t) != before {
			t.Fatal("structural preference read changed session, family, digest, activity, expiry or preference storage")
		}
	}
	assertRead(f.original, 0, "")
	f.putPreference(t, f.original, 2, 7, "org-a", "team-a")
	f.putPreference(t, f.sibling, 2, 4, "org-a", "sibling-team")
	f.putPreference(t, f.other, 2, 5, "org-a", "other-tenant-team")
	assertRead(f.original, 7, "team-a")
	assertRead(f.sibling, 4, "sibling-team")
	assertRead(f.other, 5, "other-tenant-team")
	f.putPreference(t, f.original, 2, 8, "", "")
	assertRead(f.original, 8, "")
	f.putPreference(t, f.original, 1, 9, "old-org", "old-team")
	assertRead(f.original, 9, "")

	next, _ := f.original.Bindings()
	next.Version++
	vector, _ := next.Authority.Bindings()
	vector.Session.Version = next.Version
	next.Authority, _ = session.NewAuthoritySnapshot(vector)
	current, err := session.NewSession(next)
	if err != nil {
		t.Fatal(err)
	}
	f.replaceOriginal(t, current)
	var forbidden identity.ForbiddenError
	if got, err := f.repository.ReadTeamSelection(f.ctx, f.original); !errors.As(err, &forbidden) || got != (TeamSelectionObservation{}) {
		t.Fatal("previous original generation disclosed a current preference", err)
	}
	assertRead(current, 9, "")
}

func TestReadTeamSelectionRequiresUnchangedActiveOriginal(t *testing.T) {
	f := teamSelectionObservationDatabase(t)
	f.putPreference(t, f.original, 2, 7, "org-a", "team-a")
	for _, mode := range []string{"changed original record", "changed generation", "revoked session", "revoked family", "advanced family", "expired original"} {
		t.Run(mode, func(t *testing.T) {
			defer func() {
				f.replaceOriginal(t, f.original)
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.families SET state='active',version=3 WHERE tenant_id='tenant-a'`); err != nil {
					t.Error("restore owned family fixture", err)
				}
			}()
			original := f.original
			spec, _ := original.Bindings()
			switch mode {
			case "changed original record":
				spec.Audience, spec.Authentication.Proof.Audience = "other-audience", "other-audience"
				var err error
				original, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "changed generation":
				spec.Version++
				vector, _ := spec.Authority.Bindings()
				vector.Session.Version = spec.Version
				spec.Authority, _ = session.NewAuthoritySnapshot(vector)
				current, err := session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
				f.replaceOriginal(t, current)
			case "revoked session":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id='tenant-a' AND session_id='session-a'`); err != nil {
					t.Fatal(err)
				}
			case "revoked family":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.families SET state='revoked' WHERE tenant_id='tenant-a'`); err != nil {
					t.Fatal(err)
				}
			case "advanced family":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.families SET version=4 WHERE tenant_id='tenant-a'`); err != nil {
					t.Fatal(err)
				}
			case "expired original":
				spec.IssuedAt, spec.LastActivityAt = spec.IssuedAt.Add(-2*time.Hour), spec.LastActivityAt.Add(-2*time.Hour)
				spec.Authentication.Proof.IssuedAt = spec.Authentication.Proof.IssuedAt.Add(-2 * time.Hour)
				spec.Authentication.Proof.ExpiresAt = spec.Authentication.Proof.ExpiresAt.Add(-2 * time.Hour)
				var err error
				original, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
				f.replaceOriginal(t, original)
			}
			before := f.snapshot(t)
			var forbidden identity.ForbiddenError
			if got, err := f.repository.ReadTeamSelection(f.ctx, original); !errors.As(err, &forbidden) || got != (TeamSelectionObservation{}) {
				t.Fatal("uncurrent original returned preference IDs or revision", err)
			}
			if f.snapshot(t) != before {
				t.Fatal("denied structural read changed owned storage")
			}
		})
	}
}

func TestReadTeamSelectionPreservesCancellationAndStorageFailure(t *testing.T) {
	f := teamSelectionObservationDatabase(t)
	f.putPreference(t, f.original, 2, 7, "org-a", "team-a")
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	var cancelledError identity.CancelledError
	if got, err := f.repository.ReadTeamSelection(cancelled, f.original); !errors.As(err, &cancelledError) || got != (TeamSelectionObservation{}) {
		t.Fatal("cancelled read returned data or an untyped error", err)
	}
	expired, stop := context.WithDeadline(f.ctx, time.Now().Add(-time.Second))
	defer stop()
	var deadline identity.DeadlineExceededError
	if got, err := f.repository.ReadTeamSelection(expired, f.original); !errors.As(err, &deadline) || got != (TeamSelectionObservation{}) {
		t.Fatal("expired read returned data or an untyped error", err)
	}

	ctx, pool, _ := anonymousSessionDatabase(t)
	repository, err := NewRepository(pool, Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// An installation without the optional migration is a storage failure,
	// not evidence that the original session's preference is explicitly absent.
	var unavailable identity.UnavailableError
	if got, err := repository.ReadTeamSelection(ctx, f.original); !errors.As(err, &unavailable) || got != (TeamSelectionObservation{}) {
		t.Fatal("uninstalled preference storage silently became explicit none", err)
	}
}
