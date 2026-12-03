package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgtype"
)

// The native identifier owner already bounds a complete subject partition to
// 128 (GetIdentifierState). One additional row detects overflow, not truncation.
const maximumPrivacyExportIdentifiers = 128

// Value semantics keep the registered selection immutable even if a caller
// later assigns a different constructor's result to its own local variable.
type privacyIdentifierExportContributor struct{ kind identity.IdentifierKind }

var _ PrivacyExportStagedContributor = privacyIdentifierExportContributor{}

// NewEmailPrivacyExportContributor opts into the identity/email staged V1
// projection. It exports only persisted contact identifiers, never credentials,
// normalization policy or retired values. The immutable contributor is safe
// for concurrent invocations with separate serial-use Work handles.
//
// Use only for the native tracked cohort: every subject identifier writer must
// participate in lifecycle-position tracking. Installing the position schema
// does not backfill history or qualify untracked/imported subjects. No journal,
// worker, public route or whole-export activation is supplied here.
func NewEmailPrivacyExportContributor() privacyIdentifierExportContributor {
	return privacyIdentifierExportContributor{kind: identity.IdentifierEmail}
}

// NewPhonePrivacyExportContributor selects identity/phone with the same bounded
// staged-only and native tracked-cohort requirements as the email contributor.
// Values retain their persisted representation; no normalizer runs on export.
func NewPhonePrivacyExportContributor() privacyIdentifierExportContributor {
	return privacyIdentifierExportContributor{kind: identity.IdentifierPhone}
}

func (p privacyIdentifierExportContributor) Descriptor() ContributorDescriptor {
	if !privacyExportIdentifierKind(p.kind) {
		return ContributorDescriptor{}
	}
	owner := "identity/" + string(p.kind)
	return ContributorDescriptor{Owner: owner, ContractID: owner + "/privacy-cut-v1", Version: 1}
}

const privacyIdentifierFrontierSQL = `SELECT position::text FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`

// CapturePrivacyExportCut reads the real positive subject frontier under the
// original admission's user lock. It never substitutes an aggregate version or
// wall time. Missing tracking is unavailable, including for an empty projection.
func (p privacyIdentifierExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
	tenant, subject, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if !privacyExportIdentifierKind(p.kind) || projection.ContributorID != p.Descriptor().Owner || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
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

const privacyIdentifierProjectionSQL = `SELECT identifier_id,kind,canonical_value,display_value,verified,is_primary,verified_at
 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind=$3
 ORDER BY identifier_id LIMIT $4::integer`

// CapturePrivacyExportFragment independently compares the current tracked
// frontier with its bound cut before reading any contact value or staging bytes.
// Native identifier mutations lock this same user (lockIdentifierPartition), and
// tracked terminal Work advances the frontier atomically with its lifecycle.
// Consequently this staged projection needs no historical/current fallback.
func (p privacyIdentifierExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	zero := PrivacyExportFragmentCapture{}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if !privacyExportIdentifierKind(p.kind) || binding.ContributorID != p.Descriptor().Owner || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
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
	rows, err := w.Query(ctx, p, privacyIdentifierProjectionSQL, string(tenant), string(subject), string(p.kind), int32(maximumPrivacyExportIdentifiers+1))
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	records := make([]privacyIdentifierExportRow, 0)
	for rows.Next() {
		if len(records) == maximumPrivacyExportIdentifiers {
			return zero, identity.UnavailableError{}
		}
		var record privacyIdentifierExportRow
		var verifiedAt *time.Time
		if err := rows.Scan(&record.id, &record.kind, &record.canonical, &record.display, &record.verified, &record.primary, &verifiedAt); err != nil {
			return zero, err
		}
		if verifiedAt != nil {
			record.verifiedAt = pgtype.Timestamptz{Time: *verifiedAt, Valid: true}
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	content, err := encodePrivacyIdentifierExport(p.kind, records)
	if err != nil {
		return zero, err
	}
	result := PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(content) == 0 {
		return result, nil
	}
	if err := w.Stage(ctx, p, content); err != nil {
		return zero, err
	}
	result.Classification = identity.PrivacyExportFragmentData
	return result, nil
}

func requirePrivacyIdentifierExportTracking(w Work) error {
	if w.state == nil || w.state.execution == nil || w.state.execution.coordinator == nil || !w.state.execution.coordinator.trackLifecyclePositions {
		return identity.InvalidInputError{Field: "privacy_identifier_export_tracking"}
	}
	return nil
}

func readPrivacyIdentifierFrontier(rows *WorkRows) (uint64, error) {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, identity.UnavailableError{}
	}
	var stored string
	if err := rows.Scan(&stored); err != nil {
		return 0, err
	}
	position, err := strconv.ParseUint(stored, 10, 64)
	if err != nil || position == 0 || strconv.FormatUint(position, 10) != stored || rows.Next() {
		return 0, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return position, nil
}

type privacyIdentifierExportRow struct {
	id, kind, canonical, display string
	verified, primary            bool
	verifiedAt                   pgtype.Timestamptz
}

type privacyIdentifierPortableV1 struct {
	IdentifierID string `json:"identifier_id"`
	Kind         string `json:"kind"`
	Value        string `json:"value"`
	Verified     bool   `json:"verified"`
	Primary      bool   `json:"primary"`
	VerifiedAt   string `json:"verified_at,omitempty"`
}

func encodePrivacyIdentifierExport(kind identity.IdentifierKind, rows []privacyIdentifierExportRow) ([]byte, error) {
	if !privacyExportIdentifierKind(kind) || len(rows) > maximumPrivacyExportIdentifiers {
		return nil, identity.UnavailableError{}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	records := make([]privacyIdentifierPortableV1, 0, len(rows))
	for i, row := range rows {
		if _, err := identity.ParseIdentifierID(row.id); err != nil || row.kind != string(kind) ||
			!privacyExportIdentifierText(row.canonical) || row.display != "" && !privacyExportIdentifierText(row.display) ||
			row.primary && !row.verified || row.verified && !row.verifiedAt.Valid || i > 0 && row.id <= rows[i-1].id {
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
			// Revoked rows may retain a historical time internally. Do not expose
			// it as current verification or include that internal history.
			if row.verified {
				record.VerifiedAt = instant.Format(time.RFC3339Nano)
			}
		}
		records = append(records, record)
	}
	return json.Marshal(records)
}

func privacyExportIdentifierKind(kind identity.IdentifierKind) bool {
	return kind == identity.IdentifierEmail || kind == identity.IdentifierPhone
}

func privacyExportIdentifierText(value string) bool {
	if len(value) == 0 || len(value) > 512 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r >= 0x7f && r <= 0x9f {
			return false
		}
	}
	return true
}
