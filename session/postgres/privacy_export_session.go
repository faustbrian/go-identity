package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const privacySessionExportOwner = "identity/session"

// SessionPrivacyExportContributor stages the retained primary sessions of the
// original selected subject. It requires a fully tracked native writer cohort
// and does not qualify previously untracked history or enable export admission.
type SessionPrivacyExportContributor struct {
	schema          string
	maximumDuration time.Duration
}

var _ kernel.PrivacyExportStagedContributor = (*SessionPrivacyExportContributor)(nil)

// NewSessionPrivacyExportContributor selects a single validated native schema.
// It opens no connections and grants no worker or download authority.
func NewSessionPrivacyExportContributor(config Config) (*SessionPrivacyExportContributor, error) {
	if !validSchema(config.Schema) || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return nil, identity.InvalidInputError{Field: "session_privacy_export"}
	}
	return &SessionPrivacyExportContributor{
		schema: pgx.Identifier{config.Schema}.Sanitize(), maximumDuration: config.MaximumDuration,
	}, nil
}

// Descriptor identifies the fixed native staged session owner.
func (p *SessionPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	if p == nil || p.schema == "" {
		return kernel.ContributorDescriptor{}
	}
	return kernel.ContributorDescriptor{Owner: privacySessionExportOwner, ContractID: privacySessionExportOwner + "/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads only the original locked tracked position.
func (p *SessionPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p.Descriptor().Owner == "" || ctx == nil {
		return 0, identity.InvalidInputError{Field: "session_privacy_export"}
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	return w.ReadTrackedLifecyclePosition(bounded, p)
}

// CapturePrivacyExportFragment stages only portable session IDs and times. It
// includes retained revoked and expired rows, but never auth, CSRF, bearer,
// credential, device or internal session-family metadata. Only exact absence
// at the tracked cut is not-applicable; unreadable or oversized data fails.
func (p *SessionPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	var zero kernel.PrivacyExportFragmentCapture
	if p.Descriptor().Owner == "" || ctx == nil {
		return zero, identity.InvalidInputError{Field: "session_privacy_export"}
	}
	tenant, subject, _, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, p.maximumDuration)
	defer cancel()
	position, err := w.ReadTrackedLifecyclePosition(bounded, p)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(bounded, p, privacySessionExportSQL(p.schema), string(tenant), string(subject), int32(privacySessionExportMaxRows+1))
	if err != nil {
		return zero, err
	}
	selected, err := readPrivacySessionExportRows(rows)
	if err != nil {
		return zero, err
	}
	data, err := encodePrivacySessionExportRows(selected)
	if err != nil {
		return zero, err
	}
	defer clear(data)
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(data) == 0 {
		return result, nil
	}
	if err := w.Stage(bounded, p, data); err != nil {
		return zero, err
	}
	result.Classification = identity.PrivacyExportFragmentData
	return result, nil
}

// The schema was validated and quoted at construction. The native session
// owner index orders this exact subject partition. Do not select the record
// envelope or rely on load-all/offset pagination to prove completeness.
func privacySessionExportSQL(schema string) string {
	return `SELECT session_id,record->>'IssuedAt',expires_at::text,record->>'LastActivityAt'
 FROM ` + schema + `.sessions WHERE tenant_id=$1 AND user_id=$2
 ORDER BY session_id LIMIT $3::integer`
}

func readPrivacySessionExportRows(rows *kernel.WorkRows) ([]privacySessionExportRow, error) {
	defer rows.Close()
	var selected []privacySessionExportRow
	for rows.Next() {
		if len(selected) == privacySessionExportMaxRows {
			return nil, ErrInvalidRecord
		}
		var row privacySessionExportRow
		if err := rows.Scan(&row.id, &row.issuedAt, &row.expiresAt, &row.lastActivityAt); err != nil {
			return nil, err
		}
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}
