package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const preferenceExportOwner = "identity/i18n"

// PreferenceExportCutContributor captures the locale journal's V1 position
// during the locked privacy request and later reproduces that exact history
// under borrowed primary worker authority. It does not publish or erase.
type PreferenceExportCutContributor struct{ initialized bool }

var _ kernel.PrivacyExportJournalContributor = (*PreferenceExportCutContributor)(nil)

// NewPreferenceExportCutContributor supplies the semantic i18n projection
// owner for an explicitly selected privacy graph. It uses no resources and
// registration alone does not enable export admission.
func NewPreferenceExportCutContributor() *PreferenceExportCutContributor {
	return &PreferenceExportCutContributor{initialized: true}
}

// Descriptor returns the fixed V1 locale cut contract.
func (p *PreferenceExportCutContributor) Descriptor() kernel.ContributorDescriptor {
	if p == nil || !p.initialized {
		return kernel.ContributorDescriptor{}
	}
	return kernel.ContributorDescriptor{Owner: preferenceExportOwner, ContractID: preferenceExportOwner + "/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut accepts only the native journal projection and
// borrows the exact selected tenant and subject. All SQL remains bound to the
// original Work's shorter deadline and allocation lock.
func (p *PreferenceExportCutContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p == nil || !p.initialized || ctx == nil {
		return 0, i18n.PreferenceInputError{}
	}
	tenant, subject, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if projection.ContributorID != preferenceExportOwner || projection.ProjectionID != identity.PrivacyExportSubjectJournalV1 {
		return 0, i18n.PreferenceInputError{}
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return capturePreferenceExportPosition(bounded, preferenceExportCutQuery{w, p}, i18n.PreferenceKey{TenantID: tenant, SubjectID: subject})
}

type preferenceExportCutQuery struct {
	work        kernel.PrivacyExportCutWork
	participant *PreferenceExportCutContributor
}

func (q preferenceExportCutQuery) Query(ctx context.Context, sql string, args ...any) (*kernel.WorkRows, error) {
	return q.work.Query(ctx, q.participant, sql, args...)
}

// ReadPrivacyExportJournal reopens only the exact retained history selected by
// the primary worker. A missing retained update is not an empty locale.
func (p *PreferenceExportCutContributor) ReadPrivacyExportJournal(ctx context.Context, w kernel.PrivacyExportJournalWork) (kernel.PrivacyExportFragmentCapture, error) {
	var zero kernel.PrivacyExportFragmentCapture
	if p == nil || !p.initialized || ctx == nil {
		return zero, i18n.PreferenceInputError{}
	}
	snapshot, maximum, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	fragment, content, err := readPreferenceExportFragment(ctx, preferenceExportJournalQuery{w, p}, snapshot, maximum)
	if err != nil {
		return zero, err
	}
	defer clear(content)
	if fragment.Classification == identity.PrivacyExportFragmentData {
		if err := w.Stage(ctx, p, content); err != nil {
			return zero, err
		}
	}
	return kernel.PrivacyExportFragmentCapture{Position: fragment.ObservedCheckpoint.Position, Classification: fragment.Classification}, nil
}

type preferenceExportJournalQuery struct {
	work        kernel.PrivacyExportJournalWork
	participant *PreferenceExportCutContributor
}

func (q preferenceExportJournalQuery) Query(ctx context.Context, sql string, args ...any) (*kernel.WorkRows, error) {
	return q.work.Query(ctx, q.participant, sql, args...)
}

// readPreferenceExportFragment reopens history at the supplied original cut.
// Only the primary's live borrowed Work establishes worker authority.
func readPreferenceExportFragment[R preferenceExportRows](ctx context.Context, q preferenceExportQuery[R], snapshot identity.PrivacyExportSnapshotV1, maximumBytes uint64) (identity.PrivacyExportFragmentV1, []byte, error) {
	var zero identity.PrivacyExportFragmentV1
	binding, selected := snapshot.Contributor(preferenceExportOwner)
	if !selected || binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.ProjectionID != identity.PrivacyExportSubjectJournalV1 ||
		binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 || maximumBytes == 0 || maximumBytes > 1<<30 {
		return zero, nil, identity.ErrInvalidPrivacyExportFragment
	}
	scope := snapshot.Record()
	preference, present, err := readPreferenceExportPosition(ctx, q, i18n.PreferenceKey{TenantID: scope.TenantID, SubjectID: scope.SubjectID}, binding.Checkpoint.Position)
	if err != nil {
		return zero, nil, err
	}
	classification := identity.PrivacyExportFragmentNotApplicable
	var content []byte
	if present {
		classification = identity.PrivacyExportFragmentData
		// Field order is part of the closed canonical JSON profile. Do not
		// include identifiers, raw headers, privacy state, or internal payloads.
		content, err = json.Marshal(preferenceExportContent{
			Checkpoint: binding.Checkpoint.Position, ConsentNoticeVersion: preference.ConsentNoticeVersion,
			Locale: preference.Locale, Version: preference.Version,
		})
		if err != nil {
			return zero, nil, identity.ErrInvalidPrivacyExportFragment
		}
	}
	if err := ctx.Err(); err != nil {
		clear(content)
		return zero, nil, err
	}
	if uint64(len(content)) > maximumBytes {
		clear(content)
		return zero, nil, identity.ErrInvalidPrivacyExportFragment
	}
	fragment := identity.PrivacyExportFragmentV1{
		ExportID: scope.ExportID, TenantID: scope.TenantID, SubjectID: scope.SubjectID, CommandID: scope.CommandID,
		PrivacyEpoch: scope.PrivacyEpoch, EvidenceKeyVersion: scope.EvidenceKeyVersion, SnapshotDigest: scope.Digest,
		ContributorID: preferenceExportOwner, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
		ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
		RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
		Classification: classification, ContentLength: uint64(len(content)), ContentDigest: sha256.Sum256(content),
	}
	if err := snapshot.ValidateFragment(fragment, content, maximumBytes); err != nil {
		clear(content)
		return zero, nil, err
	}
	return fragment, content, nil
}

type preferenceExportContent struct {
	Checkpoint           uint64 `json:"checkpoint"`
	ConsentNoticeVersion uint64 `json:"consentNoticeVersion"`
	Locale               string `json:"locale"`
	Version              uint64 `json:"version"`
}

// Historic preferences and the current fence are read in one primary
// statement. The empty selector verifies the newest checkpoint is retained
// before admitting a cut. A specific selector can never use the live locale.
const preferenceExportPositionSQL = `SELECT COALESCE(p.checkpoint,0)::text, COALESCE(p.closed,false),
 COALESCE(h.locale,''), COALESCE(h.version::text,''), COALESCE(h.notice_version::text,'')
 FROM identity.users u
 LEFT JOIN identity_i18n.preferences p ON p.tenant_id=u.tenant_id AND p.subject_id=u.user_id
 LEFT JOIN identity_i18n.preference_updates h ON h.tenant_id=p.tenant_id AND h.subject_id=p.subject_id
  AND h.checkpoint=COALESCE(NULLIF($3::text,'')::numeric,p.checkpoint)
  AND h.generation=p.generation AND h.privacy_epoch=p.privacy_epoch
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.status='active'`

type preferenceExportRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

type preferenceExportQuery[R preferenceExportRows] interface {
	Query(context.Context, string, ...any) (R, error)
}

// The V1 projection reserves position 1 for the empty state. A monotonic
// offset preserves existing journal checkpoints and their retained history.
// These package-local reads grant no authority: production capture must use
// the locked export admission Work, and historical reads must use its recorded
// cut under a live worker fence. Neither accepts a caller's snapshot as access.
func capturePreferenceExportPosition[R preferenceExportRows](ctx context.Context, q preferenceExportQuery[R], key i18n.PreferenceKey) (uint64, error) {
	row, err := loadPreferenceExportRow(ctx, q, key, "")
	if err != nil {
		return 0, err
	}
	if row.checkpoint == math.MaxUint64 {
		return 0, i18n.PreferenceUnavailableError{}
	}
	if _, _, err := row.at(key, row.checkpoint); err != nil {
		return 0, err
	}
	return row.checkpoint + 1, nil
}

func readPreferenceExportPosition[R preferenceExportRows](ctx context.Context, q preferenceExportQuery[R], key i18n.PreferenceKey, position uint64) (i18n.Preference, bool, error) {
	if position == 0 {
		return i18n.Preference{}, false, i18n.PreferenceInputError{}
	}
	checkpoint := position - 1
	row, err := loadPreferenceExportRow(ctx, q, key, strconv.FormatUint(checkpoint, 10))
	if err != nil {
		return i18n.Preference{}, false, err
	}
	return row.at(key, checkpoint)
}

type preferenceExportRow struct {
	checkpoint      uint64
	locale          string
	version, notice string
}

func loadPreferenceExportRow[R preferenceExportRows](ctx context.Context, q preferenceExportQuery[R], key i18n.PreferenceKey, checkpoint string) (preferenceExportRow, error) {
	if ctx == nil || key.TenantID == "" || key.SubjectID == "" {
		return preferenceExportRow{}, i18n.PreferenceInputError{}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return preferenceExportRow{}, i18n.PreferenceInputError{}
	}
	if err := ctx.Err(); err != nil {
		return preferenceExportRow{}, err
	}
	rows, err := q.Query(ctx, preferenceExportPositionSQL, string(key.TenantID), string(key.SubjectID), checkpoint)
	if err != nil {
		return preferenceExportRow{}, preferenceExportReadError(ctx)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil || ctx.Err() != nil {
			return preferenceExportRow{}, preferenceExportReadError(ctx)
		}
		return preferenceExportRow{}, i18n.PreferenceDeniedError{}
	}
	var result preferenceExportRow
	var current string
	var closed bool
	if rows.Scan(&current, &closed, &result.locale, &result.version, &result.notice) != nil || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
		return preferenceExportRow{}, preferenceExportReadError(ctx)
	}
	if closed {
		return preferenceExportRow{}, i18n.PreferenceDeniedError{}
	}
	result.checkpoint, err = strconv.ParseUint(current, 10, 64)
	if err != nil || strconv.FormatUint(result.checkpoint, 10) != current {
		return preferenceExportRow{}, i18n.PreferenceUnavailableError{}
	}
	return result, nil
}

func preferenceExportReadError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return i18n.PreferenceUnavailableError{}
}

func (r preferenceExportRow) at(key i18n.PreferenceKey, checkpoint uint64) (i18n.Preference, bool, error) {
	if checkpoint == 0 && r.locale == "" && r.version == "" && r.notice == "" {
		return i18n.Preference{}, false, nil
	}
	locale, localeErr := i18n.CanonicalLocale(r.locale)
	version, versionErr := strconv.ParseUint(r.version, 10, 64)
	notice, noticeErr := strconv.ParseUint(r.notice, 10, 64)
	if checkpoint > r.checkpoint || localeErr != nil || string(locale) != r.locale || versionErr != nil || version == 0 || version > checkpoint || noticeErr != nil || notice == 0 {
		return i18n.Preference{}, false, i18n.PreferenceUnavailableError{}
	}
	return i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: r.locale, Version: version, ConsentNoticeVersion: notice}, true, nil
}
