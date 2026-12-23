package postgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// TeamSelectionObservation is a non-authorizing preference for the supplied
// original session. PreferenceVersion is the independent revision required by
// the protected writer's CAS, not an authentication or session version. Zero
// means no preference row exists. A cleared or older-generation row retains its
// revision while Selection contains the current session scope and no team IDs.
type TeamSelectionObservation struct {
	PreferenceVersion uint64
	Selection         session.ActiveTeamSelection
}

// ReadTeamSelection reads the exact current session and its preference in one
// primary snapshot. The structural original is not a credential: the caller
// must already authenticate the current human and tenant, validate the original
// session and require current organization/team membership before disclosure.
// It must keep that original evidence and its existing deadline; this read does
// not grant membership, create validity evidence or renew admission.
//
// The complete original record, physical owner/generation/digest and active
// current family must agree. Missing, changed, revoked or expired originals
// return Forbidden. Missing preference returns version zero and explicit none;
// a former-generation preference hides both selected IDs but retains its CAS
// revision. Malformed or impossible stored state returns redacted Unavailable,
// never absence. Invalid input, cancellation and deadline errors remain typed.
// This bounded point-in-time read takes no row locks and never touches or writes
// records. It returns no bearer, authentication record or validity deadline.
func (r *Repository) ReadTeamSelection(ctx context.Context, original session.Session) (TeamSelectionObservation, error) {
	spec, err := original.Bindings()
	if err != nil || spec.Authentication.Kind == session.AuthenticationAnonymous {
		return TeamSelectionObservation{}, identity.InvalidInputError{Field: "session_team_selection_scope"}
	}
	if ctx == nil || r == nil || r.pool == nil || r.pool.Raw() == nil || r.schema == "" || r.maximumDuration <= 0 {
		return TeamSelectionObservation{}, identity.InvalidInputError{Field: "session_postgres_configuration"}
	}
	canonical, _, err := encodeRecord(original)
	if err != nil {
		return TeamSelectionObservation{}, identity.InvalidInputError{Field: "session_team_selection_scope"}
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return TeamSelectionObservation{}, readError(bounded, err)
	}
	conn, err := r.pool.Acquire(bounded)
	if err != nil {
		return TeamSelectionObservation{}, readError(bounded, err)
	}
	defer conn.Release()
	var row nativeTeamSelectionObservation
	err = conn.QueryRow(bounded, teamSelectionObservationSQL(r.schema), string(spec.TenantID), spec.SessionID).Scan(row.destinations()...)
	if bounded.Err() != nil {
		return TeamSelectionObservation{}, readError(bounded, bounded.Err())
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return TeamSelectionObservation{}, identity.ForbiddenError{}
	}
	if err != nil {
		return TeamSelectionObservation{}, readError(bounded, err)
	}
	stored, err := row.original.decode(spec.TenantID, spec.SessionID, nil)
	if err != nil {
		return TeamSelectionObservation{}, identity.UnavailableError{}
	}
	encoded, _, err := encodeRecord(stored.Session)
	if err != nil {
		return TeamSelectionObservation{}, identity.UnavailableError{}
	}
	if stored.Revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != spec.FamilyVersion || !bytes.Equal(canonical, encoded) {
		return TeamSelectionObservation{}, identity.ForbiddenError{}
	}
	if _, err := original.LifetimeAcross(row.now); err != nil {
		return TeamSelectionObservation{}, identity.ForbiddenError{}
	}
	return row.preference.decode(spec)
}

func teamSelectionObservationSQL(schema string) string {
	return `SELECT s.record::text,s.state,f.state,f.version::text,s.expires_at,s.tenant_id,s.session_id,
 s.user_id,s.family_id,s.version::text,s.family_version::text,s.digest_version,s.digest,
 p.session_version::text,p.preference_version::text,p.organization_id,p.team_id,clock_timestamp()
 FROM ` + schema + `.sessions s
 JOIN ` + schema + `.families f USING(tenant_id,family_id,user_id)
 LEFT JOIN ` + schema + `.team_selections p ON p.tenant_id=s.tenant_id AND p.session_id=s.session_id
 WHERE s.tenant_id=$1 AND s.session_id=$2`
}

type nativeTeamSelectionObservation struct {
	original   primaryStoredRow
	preference storedTeamSelectionPreference
	now        time.Time
}

func (r *nativeTeamSelectionObservation) destinations() []any {
	return append(r.original.destinations(), &r.preference.sessionVersion, &r.preference.preferenceVersion,
		&r.preference.organizationID, &r.preference.teamID, &r.now)
}

type storedTeamSelectionPreference struct {
	sessionVersion, preferenceVersion *string
	organizationID, teamID            *string
}

func (r storedTeamSelectionPreference) decode(original session.SessionSpec) (TeamSelectionObservation, error) {
	observation := TeamSelectionObservation{Selection: session.ActiveTeamSelection{
		TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: session.SessionVersion(original.Version),
	}}
	if r.sessionVersion == nil && r.preferenceVersion == nil && r.organizationID == nil && r.teamID == nil {
		return observation, nil
	}
	if r.sessionVersion == nil || r.preferenceVersion == nil || (r.organizationID == nil) != (r.teamID == nil) {
		return TeamSelectionObservation{}, identity.UnavailableError{}
	}
	generation, validGeneration := teamSelectionStoredVersion(*r.sessionVersion)
	revision, validRevision := teamSelectionStoredVersion(*r.preferenceVersion)
	if !validGeneration || !validRevision || generation > original.Version {
		return TeamSelectionObservation{}, identity.UnavailableError{}
	}
	if r.organizationID != nil && (!scopeID(*r.organizationID) || !scopeID(*r.teamID)) {
		return TeamSelectionObservation{}, identity.UnavailableError{}
	}
	observation.PreferenceVersion = revision
	if generation < original.Version || r.organizationID == nil {
		return observation, nil
	}
	vector, err := original.Authority.Bindings()
	if err != nil || vector.Organization.Present && vector.ActiveOrganizationID != *r.organizationID {
		return TeamSelectionObservation{}, identity.UnavailableError{}
	}
	observation.Selection.OrganizationID = *r.organizationID
	observation.Selection.TeamID = *r.teamID
	return observation, nil
}

func teamSelectionStoredVersion(raw string) (uint64, bool) {
	value, err := strconv.ParseUint(raw, 10, 64)
	return value, err == nil && value != 0 && strconv.FormatUint(value, 10) == raw
}
