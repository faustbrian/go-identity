package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgtype"
)

type privacyIdentityUsernameExportContributor struct{}

var _ PrivacyExportStagedContributor = privacyIdentityUsernameExportContributor{}

// NewIdentityWithUsernamePrivacyExportContributor opts into the identity-owner
// staged V1 projection of the canonical active profile followed by its current
// usernames. Register this instead of NewIdentityPrivacyExportContributor, not
// alongside it: both represent the same identity owner and cut contract. The
// existing profile-only constructor and separate email/phone owners are unchanged.
//
// Only the explicitly qualified native tracked cohort is supported. Registration,
// profile and identifier writers must retain the original user lock through
// lifecycle-position advancement; a positive position alone does not qualify
// untracked history. Retired values, comparison policy, versions, credentials,
// image URLs and attributes are excluded. Missing identity or changed cut fails
// closed; an absent optional username retains the profile. The immutable value
// supports concurrent invocations with separate serial-use Work handles. It
// supplies no worker, transport, or arbitrary consumer read access.
// Select the existing IdentifierNormalizationMigrationSource before enabling
// this projection, as required by the native username registration/rename
// writers. Unbound legacy usernames fail closed rather than gaining portable
// qualification from an unrelated later lifecycle event.
func NewIdentityWithUsernamePrivacyExportContributor() privacyIdentityUsernameExportContributor {
	return privacyIdentityUsernameExportContributor{}
}

func (privacyIdentityUsernameExportContributor) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity", ContractID: "identity/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads only the native positive subject frontier under
// original admission's retained user lock; missing tracking is unavailable.
func (p privacyIdentityUsernameExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
	tenant, subject, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if projection.ContributorID != p.Descriptor().Owner || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, invalidPlan()
	}
	if err := requirePrivacyIdentifierExportTracking(w.state.work); err != nil {
		return 0, err
	}
	rows, err := w.Query(ctx, p, privacyIdentifierFrontierSQL, string(tenant), string(subject))
	if err != nil {
		return 0, err
	}
	return readPrivacyIdentifierFrontier(rows)
}

// Native lockIdentifierPartition/GetIdentifierState cap the complete live
// subject partition, not just usernames, at 128. Read one sentinel via the
// existing (tenant_id,user_id,identifier_id) primary key. CASE keeps contact
// values out of the projection while still detecting an over-cap partition.
// The fresh statement time follows admission's user lock, unlike transaction
// start time, so native Verification.Validate can reject future stored times
// without rejecting a writer that committed while admission awaited the lock.
const privacyIdentityUsernameProjectionSQL = `SELECT user_id,kind,
 CASE WHEN kind='username' THEN identifier_id ELSE '' END,
 CASE WHEN kind='username' THEN canonical_value ELSE '' END,
 CASE WHEN kind='username' THEN display_value ELSE '' END,
 CASE WHEN kind='username' THEN verified ELSE false END,
 CASE WHEN kind='username' THEN is_primary ELSE false END,
 CASE WHEN kind='username' THEN verified_at ELSE NULL END,
 CASE WHEN kind='username' THEN version::text ELSE NULL END,
 CASE WHEN kind='username' THEN normalization_profile ELSE NULL END,
 CASE WHEN kind='username' THEN normalization_version::text ELSE NULL END,
 CASE WHEN kind='username' THEN verification_state ELSE NULL END,
 CASE WHEN kind='username' THEN verification_version::text ELSE NULL END,
 statement_timestamp()
 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2
 ORDER BY identifier_id LIMIT $3::integer`

// CapturePrivacyExportFragment rechecks the exact cut before reading the
// canonical profile and complete identifier partition under that same user
// lock. Both projections validate before one encrypted stage; no partial
// profile, newer username or invented absence can replace an unavailable cut.
func (p privacyIdentityUsernameExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	zero := PrivacyExportFragmentCapture{}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != p.Descriptor().Owner || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		return zero, invalidPlan()
	}
	projection := w.state.access.state.projection
	if projection.ContributorID != binding.ContributorID || projection.ProjectionID != binding.ProjectionID {
		return zero, invalidPlan()
	}
	if err := requirePrivacyIdentifierExportTracking(w.state.access.state.work); err != nil {
		return zero, err
	}
	frontier, err := w.Query(ctx, p, privacyIdentifierFrontierSQL, string(tenant), string(subject))
	if err != nil {
		return zero, err
	}
	position, err := readPrivacyIdentifierFrontier(frontier)
	if err != nil {
		return zero, err
	}
	if position != binding.Checkpoint.Position {
		return zero, identity.UnavailableError{}
	}
	profileRows, err := w.Query(ctx, p, privacyIdentityProjectionSQL, string(tenant), string(subject))
	if err != nil {
		return zero, err
	}
	profile, err := readPrivacyIdentityExport(profileRows)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(ctx, p, privacyIdentityUsernameProjectionSQL, string(tenant), string(subject), int32(maximumPrivacyExportIdentifiers+1))
	if err != nil {
		return zero, err
	}
	usernames, err := readPrivacyIdentityUsernameExport(rows, subject)
	if err != nil {
		return zero, err
	}
	content, err := encodePrivacyIdentityUsernameExport(subject, profile, usernames)
	if err != nil {
		return zero, err
	}
	if err := w.Stage(ctx, p, content); err != nil {
		return zero, err
	}
	return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentData}, nil
}

func readPrivacyIdentityUsernameExport(rows *WorkRows, subject identity.UserID) ([]privacyIdentifierExportRow, error) {
	defer rows.Close()
	var usernames []privacyIdentifierExportRow
	count := 0
	for rows.Next() {
		if count == maximumPrivacyExportIdentifiers {
			return nil, identity.UnavailableError{}
		}
		count++
		var user string
		var row privacyIdentifierExportRow
		var verifiedAt *time.Time
		var version, profile, revision, verificationVersion *string
		var verificationState *int64
		var observedAt time.Time
		if err := rows.Scan(&user, &row.kind, &row.id, &row.canonical, &row.display, &row.verified, &row.primary, &verifiedAt, &version, &profile, &revision, &verificationState, &verificationVersion, &observedAt); err != nil {
			return nil, err
		}
		if user != string(subject) {
			return nil, identity.UnavailableError{}
		}
		if row.kind != string(identity.IdentifierUsername) {
			continue
		}
		// Native registration and rename require an explicitly bound comparison
		// policy. A legacy unbound username is not qualified merely because a
		// later unrelated tracked event established a positive subject frontier.
		if version == nil || profile == nil || revision == nil || *profile == "" || verificationState == nil || verificationVersion == nil || *verificationState < 1 || *verificationState > 3 {
			return nil, identity.UnavailableError{}
		}
		recordVersion, versionErr := strconv.ParseUint(*version, 10, 64)
		normalizationVersion, revisionErr := strconv.ParseUint(*revision, 10, 32)
		verifiedVersion, verificationErr := strconv.ParseUint(*verificationVersion, 10, 64)
		identifier := identity.Identifier{ID: identity.IdentifierID(row.id), UserID: subject, Kind: identity.IdentifierUsername,
			CanonicalValue: row.canonical, DisplayValue: row.display, Verified: row.verified, Primary: row.primary,
			Version: recordVersion, NormalizationProfile: *profile, NormalizationVersion: uint32(normalizationVersion)}
		verification := identity.Verification{IdentifierID: identifier.ID, State: identity.VerificationState(*verificationState), Version: verifiedVersion}
		if verifiedAt != nil {
			verification.VerifiedAt = *verifiedAt
		}
		if versionErr != nil || revisionErr != nil || verificationErr != nil || strconv.FormatUint(recordVersion, 10) != *version ||
			strconv.FormatUint(normalizationVersion, 10) != *revision || strconv.FormatUint(verifiedVersion, 10) != *verificationVersion ||
			identifier.Validate(subject) != nil || verification.Validate(identifier, observedAt) != nil {
			return nil, identity.UnavailableError{}
		}
		if verifiedAt != nil {
			row.verifiedAt = pgtype.Timestamptz{Time: *verifiedAt, Valid: true}
		}
		usernames = append(usernames, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return usernames, nil
}

func encodePrivacyIdentityUsernameExport(subject identity.UserID, profile []privacyIdentityExportRow, usernames []privacyIdentifierExportRow) ([]byte, error) {
	content, err := encodePrivacyIdentityExport(subject, profile)
	if err != nil {
		return nil, err
	}
	if len(usernames) > maximumPrivacyExportIdentifiers {
		return nil, identity.UnavailableError{}
	}
	if len(usernames) == 0 {
		return content, nil
	}
	records := make([]privacyIdentifierPortableV1, 0, len(usernames))
	for i, row := range usernames {
		if _, err := identity.ParseIdentifierID(row.id); err != nil || row.kind != string(identity.IdentifierUsername) ||
			!privacyExportIdentifierText(row.canonical) || row.display != "" && !privacyExportIdentifierText(row.display) ||
			row.primary && !row.verified || row.verified && !row.verifiedAt.Valid || i > 0 && row.id <= usernames[i-1].id {
			return nil, identity.UnavailableError{}
		}
		value := row.display
		if value == "" {
			value = row.canonical
		}
		record := privacyIdentifierPortableV1{IdentifierID: row.id, Kind: row.kind, Value: value, Verified: row.verified, Primary: row.primary}
		if row.verifiedAt.Valid {
			instant := row.verifiedAt.Time.UTC()
			if row.verifiedAt.InfinityModifier != pgtype.Finite || instant.IsZero() || instant.Year() < 1 || instant.Year() > 9999 || instant.Nanosecond()%1000 != 0 {
				return nil, identity.UnavailableError{}
			}
			// As in the separate contact projection, a revoked verification's
			// retained historical timestamp is not current portable verification.
			if row.verified {
				record.VerifiedAt = instant.Format(time.RFC3339Nano)
			}
		}
		records = append(records, record)
	}
	identifiers, err := json.Marshal(records)
	if err != nil {
		return nil, err
	}
	// Each owner supplies one ordered JSON array. Identity must precede its
	// username identifiers for the existing portable V1 category dispatcher.
	content[len(content)-1] = ','
	return append(content, identifiers[1:]...), nil
}
