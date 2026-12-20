package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// WorkRows bounds one native result to 256 rows. Keep this complete-history
// profile within that existing owner bound; overflow is never truncated.
const maximumEmailVerificationHistoryExport = 256

type privacyEmailHistoryExportContributor struct{}

var _ PrivacyExportStagedContributor = privacyEmailHistoryExportContributor{}

// NewEmailWithVerificationHistoryPrivacyExportContributor selects canonical
// current email identifiers and actual native verification history instead of
// the older current-contact array. Register only one email constructor. It
// retains the V1 cut/stage owner: admission stores the exact encrypted bytes,
// and historical snapshots never recapture or rewrite them after selection.
//
// Install EmailVerificationHistoryMigrationSource and select both native
// tracking flags on every writer from actual user creation onward. Old/imported
// users fail closed; this constructor never invents or backfills their past.
// It exports no email values in history, OTPs, risk/provider payloads or policy
// internals. No HTTP, worker, lifecycle deletion or transport is enabled.
func NewEmailWithVerificationHistoryPrivacyExportContributor() privacyEmailHistoryExportContributor {
	return privacyEmailHistoryExportContributor{}
}

func (privacyEmailHistoryExportContributor) Descriptor() ContributorDescriptor {
	return NewEmailPrivacyExportContributor().Descriptor()
}

func (p privacyEmailHistoryExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
	tenant, subject, _, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	rows, err := w.Query(ctx, p, emailVerificationCoverageSQL, string(tenant), string(subject))
	if err != nil {
		return 0, err
	}
	if err := requireEmailVerificationCoverage(rows); err != nil {
		return 0, err
	}
	return w.ReadTrackedLifecyclePosition(ctx, p)
}

const emailVerificationCoverageSQL = `SELECT command_id FROM identity.email_verification_tracking WHERE tenant_id=$1 AND user_id=$2`

func requireEmailVerificationCoverage(rows *WorkRows) error {
	defer rows.Close()
	var command string
	if !rows.Next() || rows.Scan(&command) != nil {
		return identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(command); err != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

const emailHistoryIdentifiersSQL = `SELECT identifier_id,canonical_value,version::text,verification_version::text,verification_state,verified,is_primary,verified_at
 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email'
 ORDER BY identifier_id LIMIT $3::integer`

const emailVerificationHistoryExportSQL = `SELECT identifier_id,command_id,identifier_version::text,verification_version::text,state,removed,recorded_at,verified_at
 FROM identity.email_verification_history WHERE tenant_id=$1 AND user_id=$2
 ORDER BY identifier_id,email_verification_history.identifier_version LIMIT $3::integer`

func (p privacyEmailHistoryExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	zero := PrivacyExportFragmentCapture{}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != p.Descriptor().Owner || binding.ContractMajor != 1 || binding.ContractMinor != 0 {
		return zero, identity.UnavailableError{}
	}
	position, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return zero, err
	}
	content, err := captureEmailHistoryContent(ctx, w, p, tenant, subject)
	if err != nil {
		return zero, err
	}
	if len(content) == 0 {
		return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
	}
	defer clear(content)
	if err := w.Stage(ctx, p, content); err != nil {
		return zero, err
	}
	return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentData}, nil
}

// Only the already authenticated owner's projection read/encoding is shared.
// Each selected factory independently authenticates its own exact native cut;
// no plaintext getter or new storage authority is exposed outside this package.
func captureEmailHistoryContent(ctx context.Context, w PrivacyExportFragmentWork, p PrivacyExportStagedContributor, tenant identity.TenantID, subject identity.UserID) ([]byte, error) {
	coverage, err := w.Query(ctx, p, emailVerificationCoverageSQL, string(tenant), string(subject))
	if err != nil {
		return nil, err
	}
	if err := requireEmailVerificationCoverage(coverage); err != nil {
		return nil, err
	}
	rows, err := w.Query(ctx, p, emailHistoryIdentifiersSQL, string(tenant), string(subject), maximumPrivacyExportIdentifiers+1)
	if err != nil {
		return nil, err
	}
	identifiers, err := readEmailHistoryIdentifiers(rows)
	if err != nil {
		return nil, err
	}
	rows, err = w.Query(ctx, p, emailVerificationHistoryExportSQL, string(tenant), string(subject), maximumEmailVerificationHistoryExport+1)
	if err != nil {
		return nil, err
	}
	history, err := readEmailVerificationHistory(rows)
	if err != nil {
		return nil, err
	}
	return encodeEmailHistoryExport(identifiers, history)
}

type emailHistoryIdentifier struct {
	ID                  string                     `json:"identifier_id"`
	CanonicalValue      string                     `json:"canonical_value"`
	Version             uint64                     `json:"identifier_version"`
	VerificationVersion uint64                     `json:"verification_version"`
	State               identity.VerificationState `json:"-"`
	Verified            bool                       `json:"verified"`
	Primary             bool                       `json:"primary"`
	VerifiedAt          time.Time                  `json:"-"`
}

type emailVerificationHistoryRow struct {
	IdentifierID                           string
	CommandID                              string
	IdentifierVersion, VerificationVersion uint64
	State                                  identity.VerificationState
	Removed                                bool
	At, VerifiedAt                         time.Time
}

func readEmailHistoryIdentifiers(rows *WorkRows) ([]emailHistoryIdentifier, error) {
	defer rows.Close()
	var result []emailHistoryIdentifier
	for rows.Next() {
		if len(result) == maximumPrivacyExportIdentifiers {
			return nil, identity.UnavailableError{}
		}
		var value emailHistoryIdentifier
		var version, verification string
		var state int16
		var verifiedAt *time.Time
		if err := rows.Scan(&value.ID, &value.CanonicalValue, &version, &verification, &state, &value.Verified, &value.Primary, &verifiedAt); err != nil {
			return nil, err
		}
		value.State = identity.VerificationState(state)
		var err error
		if value.Version, err = emailHistoryVersion(version); err != nil {
			return nil, err
		}
		if value.VerificationVersion, err = emailHistoryVersion(verification); err != nil {
			return nil, err
		}
		if verifiedAt != nil {
			value.VerifiedAt = verifiedAt.UTC()
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func readEmailVerificationHistory(rows *WorkRows) ([]emailVerificationHistoryRow, error) {
	defer rows.Close()
	var result []emailVerificationHistoryRow
	for rows.Next() {
		if len(result) == maximumEmailVerificationHistoryExport {
			return nil, identity.UnavailableError{}
		}
		var value emailVerificationHistoryRow
		var version, verification string
		var state int16
		var verifiedAt *time.Time
		if err := rows.Scan(&value.IdentifierID, &value.CommandID, &version, &verification, &state, &value.Removed, &value.At, &verifiedAt); err != nil {
			return nil, err
		}
		value.State = identity.VerificationState(state)
		var err error
		if value.IdentifierVersion, err = emailHistoryVersion(version); err != nil {
			return nil, err
		}
		if value.VerificationVersion, err = emailHistoryVersion(verification); err != nil {
			return nil, err
		}
		value.At = value.At.UTC()
		if verifiedAt != nil {
			value.VerifiedAt = verifiedAt.UTC()
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func emailHistoryVersion(raw string) (uint64, error) {
	version, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != raw {
		return 0, identity.UnavailableError{}
	}
	return version, nil
}

func encodeEmailHistoryExport(identifiers []emailHistoryIdentifier, history []emailVerificationHistoryRow) ([]byte, error) {
	invalid := identity.UnavailableError{}
	if len(identifiers) > maximumPrivacyExportIdentifiers || len(history) > maximumEmailVerificationHistoryExport {
		return nil, invalid
	}
	last := make(map[string]emailVerificationHistoryRow)
	portable := make([]map[string]any, 0, len(history))
	for index, row := range history {
		if _, err := identity.ParseIdentifierID(row.IdentifierID); err != nil {
			return nil, invalid
		}
		if _, err := identity.ParseCommandID(row.CommandID); err != nil || row.IdentifierVersion == 0 || row.VerificationVersion == 0 || !postgresExactTime(row.At) ||
			row.State < identity.VerificationPending || row.State > identity.VerificationRevoked || row.Removed && row.State != identity.VerificationRevoked ||
			row.State == identity.VerificationPending && !row.VerifiedAt.IsZero() || row.State == identity.VerificationVerified && row.VerifiedAt.IsZero() ||
			!row.VerifiedAt.IsZero() && (!postgresExactTime(row.VerifiedAt) || row.VerifiedAt.After(row.At)) {
			return nil, invalid
		}
		prior, exists := last[row.IdentifierID]
		if !exists {
			if row.IdentifierVersion != 1 || row.VerificationVersion != 1 || row.Removed || index > 0 && row.IdentifierID <= history[index-1].IdentifierID {
				return nil, invalid
			}
		} else if row.IdentifierID != history[index-1].IdentifierID || prior.Removed || prior.IdentifierVersion == ^uint64(0) || row.IdentifierVersion != prior.IdentifierVersion+1 || row.VerificationVersion < prior.VerificationVersion || row.VerificationVersion-prior.VerificationVersion > 1 || row.At.Before(prior.At) {
			return nil, invalid
		}
		last[row.IdentifierID] = row
		state := map[identity.VerificationState]string{identity.VerificationPending: "pending", identity.VerificationVerified: "verified", identity.VerificationRevoked: "revoked"}[row.State]
		entry := map[string]any{"identifier_id": row.IdentifierID, "command_id": row.CommandID, "identifier_version": row.IdentifierVersion, "verification_version": row.VerificationVersion, "state": state, "removed": row.Removed, "recorded_at": row.At.Format(time.RFC3339Nano)}
		if !row.VerifiedAt.IsZero() {
			entry["verified_at"] = row.VerifiedAt.Format(time.RFC3339Nano)
		}
		portable = append(portable, entry)
	}
	for index, value := range identifiers {
		latest, found := last[value.ID]
		if !found || latest.Removed || value.Version != latest.IdentifierVersion || value.VerificationVersion != latest.VerificationVersion || value.State != latest.State || value.VerifiedAt != latest.VerifiedAt ||
			(!privacyExportIdentifierText(value.CanonicalValue) || len(value.CanonicalValue) > 254) || value.Verified != (value.State == identity.VerificationVerified) || value.Primary && !value.Verified || index > 0 && value.ID <= identifiers[index-1].ID {
			return nil, invalid
		}
		delete(last, value.ID)
	}
	for _, value := range last {
		if !value.Removed {
			return nil, invalid
		}
	}
	if len(identifiers) == 0 && len(history) == 0 {
		return nil, nil
	}
	if identifiers == nil {
		identifiers = []emailHistoryIdentifier{}
	}
	return json.Marshal(struct {
		Schema      string                   `json:"schema"`
		Identifiers []emailHistoryIdentifier `json:"identifiers"`
		History     []map[string]any         `json:"verification_history"`
	}{"identity.email.verification-history.v1", identifiers, portable})
}
