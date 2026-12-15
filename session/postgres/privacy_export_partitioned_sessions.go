package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PartitionedSessionPrivacyExportContributor projects one semantic owner of
// the native session table. Construct and register the pair together, instead
// of the legacy aggregate contributor. Neither constructor enables admission
// or qualifies an untracked writer cohort.
type PartitionedSessionPrivacyExportContributor struct {
	source    SessionPrivacyExportContributor
	anonymous bool
}

var _ kernel.PrivacyExportStagedContributor = (*PartitionedSessionPrivacyExportContributor)(nil)

// NewPartitionedSessionPrivacyExportContributors returns, in order, the
// identity/session and identity/anonymous staged owners of the same native
// schema. The original NewSessionPrivacyExportContributor remains aggregate.
// Anonymous rows are exactly AuthenticationAnonymous; the other supported
// AuthenticationKind values belong only to identity/session. Unknown kinds
// fail both projections. Registering the legacy aggregate with the pair is
// invalid because its identity/session descriptor duplicates the paired owner.
func NewPartitionedSessionPrivacyExportContributors(config Config) (sessions, anonymous *PartitionedSessionPrivacyExportContributor, err error) {
	source, err := NewSessionPrivacyExportContributor(config)
	if err != nil {
		return nil, nil, err
	}
	return &PartitionedSessionPrivacyExportContributor{source: *source},
		&PartitionedSessionPrivacyExportContributor{source: *source, anonymous: true}, nil
}

func (p *PartitionedSessionPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	if p == nil || p.source.Descriptor().Owner == "" {
		return kernel.ContributorDescriptor{}
	}
	owner := privacySessionExportOwner
	if p.anonymous {
		owner = "identity/anonymous"
	}
	return kernel.ContributorDescriptor{Owner: owner, ContractID: owner + "/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut requires the same positive native lifecycle frontier
// and original user lock as the aggregate projection; it never infers a cut
// from record versions or a missing row.
func (p *PartitionedSessionPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p.Descriptor().Owner == "" || ctx == nil {
		return 0, identity.InvalidInputError{Field: "session_privacy_export"}
	}
	bounded, cancel := context.WithTimeout(ctx, p.source.maximumDuration)
	defer cancel()
	return w.ReadTrackedLifecyclePosition(bounded, p)
}

// CapturePrivacyExportFragment includes retained active, revoked and expired
// sessions, without reading credential/authentication envelopes. Exact native
// kind and portable metadata must be valid across the complete bounded subject
// range before either semantic partition can report data or absence.
func (p *PartitionedSessionPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	var zero kernel.PrivacyExportFragmentCapture
	if p.Descriptor().Owner == "" || ctx == nil {
		return zero, identity.InvalidInputError{Field: "session_privacy_export"}
	}
	tenant, subject, _, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, p.source.maximumDuration)
	defer cancel()
	position, err := w.ReadTrackedLifecyclePosition(bounded, p)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(bounded, p, partitionedPrivacySessionExportSQL(p.source.schema), string(tenant), string(subject), int32(privacySessionExportMaxRows+1))
	if err != nil {
		return zero, err
	}
	selected, err := readPartitionedPrivacySessionExportRows(rows, p.anonymous)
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

// The existing (tenant_id,user_id,session_id) index bounds the complete range.
// Filtering by kind in SQL would hide malformed/unrecognized rows from both
// owners and falsely certify absence. Preserve JSON type before scalar text
// extraction: the string "2" is not the native uint8 discriminator 2.
func partitionedPrivacySessionExportSQL(schema string) string {
	return `SELECT session_id,record->>'IssuedAt',expires_at::text,record->>'LastActivityAt',
 COALESCE(CASE WHEN jsonb_typeof(record->'Authentication')='object'
 AND jsonb_typeof(record#>'{Authentication,Kind}')='number'
 THEN record#>>'{Authentication,Kind}' END,'')
 FROM ` + schema + `.sessions WHERE tenant_id=$1 AND user_id=$2
 ORDER BY session_id LIMIT $3::integer`
}

type privacySessionPartitionRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

func readPartitionedPrivacySessionExportRows(rows privacySessionPartitionRows, anonymous bool) ([]privacySessionExportRow, error) {
	defer rows.Close()
	var all, selected []privacySessionExportRow
	for rows.Next() {
		if len(all) == privacySessionExportMaxRows {
			return nil, ErrInvalidRecord
		}
		var row privacySessionExportRow
		var kind string
		if err := rows.Scan(&row.id, &row.issuedAt, &row.expiresAt, &row.lastActivityAt, &kind); err != nil {
			return nil, err
		}
		// session.AuthenticationKind is closed: Verified=1, Anonymous=2,
		// OTP=3, MagicLink=4, TrustedDevice=5. Zero/unknown is invalid.
		switch kind {
		case "1", "2", "3", "4", "5":
		default:
			return nil, ErrInvalidRecord
		}
		all = append(all, row)
		if (kind == "2") == anonymous {
			selected = append(selected, row)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Validate ordering/times even for the other owner. Excluding its invalid
	// metadata must not turn a corrupt subject cut into successful absence.
	validated, err := encodePrivacySessionExportRows(all)
	clear(validated)
	if err != nil {
		return nil, err
	}
	return selected, nil
}
