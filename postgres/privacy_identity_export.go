package postgres

import (
	"context"
	"encoding/json"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

type privacyIdentityExportContributor struct{}

var _ PrivacyExportStagedContributor = privacyIdentityExportContributor{}

// NewIdentityPrivacyExportContributor opts into the identity staged V1
// projection: one active identity's original opaque ID, status and optional
// persisted built-in profile name. The immutable contributor is safe for
// concurrent invocations with separate serial-use Work handles.
//
// This first closed profile deliberately excludes raw image URLs, which may
// carry query credentials, and arbitrary or typed attributes, which require
// separately approved projection/redaction. Provider data, credentials and
// internal versions are never selected. No worker, store, transport or
// whole-export activation is supplied here.
//
// Use only for the native tracked cohort: every subject and profile writer
// must participate in lifecycle-position tracking under the same user lock.
// Installing the position schema neither backfills nor qualifies history.
func NewIdentityPrivacyExportContributor() privacyIdentityExportContributor {
	return privacyIdentityExportContributor{}
}

func (privacyIdentityExportContributor) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity", ContractID: "identity/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads the positive tracked subject frontier under
// the original admission's active user lock. Missing tracking is unavailable;
// aggregate versions, timestamps and current-state inference are not cuts.
func (p privacyIdentityExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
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

// Both relations have the exact (tenant_id,user_id) primary key. The LEFT JOIN
// preserves old structural identities without inventing a profile name.
const privacyIdentityProjectionSQL = `SELECT u.user_id,u.status,p.name
 FROM identity.users u LEFT JOIN identity.user_profiles p USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2`

// CapturePrivacyExportFragment independently rechecks the exact bound frontier
// before selecting portable fields. Native profile/status writers lock the
// same original user; a changed frontier, missing identity or nonactive row is
// unavailable, never not-applicable or a mutable-current fallback.
func (p privacyIdentityExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	zero := PrivacyExportFragmentCapture{}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != p.Descriptor().Owner || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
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
	rows, err := w.Query(ctx, p, privacyIdentityProjectionSQL, string(tenant), string(subject))
	if err != nil {
		return zero, err
	}
	records, err := readPrivacyIdentityExport(rows)
	if err != nil {
		return zero, err
	}
	content, err := encodePrivacyIdentityExport(subject, records)
	if err != nil {
		return zero, err
	}
	if err := w.Stage(ctx, p, content); err != nil {
		return zero, err
	}
	return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentData}, nil
}

type privacyIdentityExportRow struct {
	id, status string
	name       *string
}

func readPrivacyIdentityExport(rows *WorkRows) ([]privacyIdentityExportRow, error) {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, identity.UnavailableError{}
	}
	var row privacyIdentityExportRow
	if err := rows.Scan(&row.id, &row.status, &row.name); err != nil {
		return nil, err
	}
	if rows.Next() {
		return nil, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return []privacyIdentityExportRow{row}, nil
}

type privacyIdentityPortableV1 struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Name   string `json:"name,omitempty"`
}

func encodePrivacyIdentityExport(subject identity.UserID, rows []privacyIdentityExportRow) ([]byte, error) {
	if len(rows) != 1 {
		return nil, identity.UnavailableError{}
	}
	row := rows[0]
	// IdentifierID and UserID share the native directory-ID structure. Do not
	// parse SubjectID's generated-ID format: imported opaque IDs must survive.
	if _, err := identity.ParseIdentifierID(row.id); err != nil || row.id != string(subject) || row.status != string(identity.StatusActive) {
		return nil, identity.UnavailableError{}
	}
	record := privacyIdentityPortableV1{ID: row.id, Status: row.status}
	if row.name != nil {
		// Match the native ProfileService/user_profiles UTF-8 byte contract;
		// contact-identifier normalization or control rules do not apply here.
		if len(*row.name) > 256 || !utf8.ValidString(*row.name) {
			return nil, identity.UnavailableError{}
		}
		record.Name = *row.name
	}
	return json.Marshal([1]privacyIdentityPortableV1{record})
}
