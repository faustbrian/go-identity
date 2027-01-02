package mfapostgres

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

type mfaFactorsPrivacyExportContributor struct{ devices bool }

var _ kernel.PrivacyExportStagedContributor = mfaFactorsPrivacyExportContributor{}

// NewMFAFactorsPrivacyExportContributor selects one native staged V1
// projection of every MFA factor for identity/mfa, instead of the TOTP-only
// or TOTP-and-device contributor; they share the owner and contract and must
// not be selected together. It exports each retained TOTP and OTP factor and
// each retained security-key enrollment with its opaque ID, kind ("totp",
// "otp" or "security-key"), creation time and the label its holder gave it,
// in every retained state. A security key removed without a retained row
// has nothing left to export. Recipients, secrets, envelopes, credential IDs,
// public keys, proofs and recovery material are never selected. Existing
// profiles and their portable output are unchanged.
//
// Use only for a native cohort whose relevant writers have always selected
// lifecycle-position tracking. The native factor, factor-reference,
// recovery histories must be installed; OTP and security-key factors are
// read where their storage exists, and labels where their columns exist. A
// reference without its native row (other than a removed security key), a
// native row without its reference, duplicate IDs and more than 100 rows
// fail closed. Only known complete absence is not-applicable.
//
// Construction performs no I/O. The immutable value borrows the original
// bounded Work, owning no pool, transaction, goroutine or callback.
// Independent invocations may overlap.
func NewMFAFactorsPrivacyExportContributor() mfaFactorsPrivacyExportContributor {
	return mfaFactorsPrivacyExportContributor{}
}

// NewMFAFactorsDevicesPrivacyExportContributor adds the account's trusted
// devices to NewMFAFactorsPrivacyExportContributor's projection, as
// NewMFADevicesPrivacyExportContributor adds them to the TOTP one, with the
// same installation prerequisites for devices.
func NewMFAFactorsDevicesPrivacyExportContributor() mfaFactorsPrivacyExportContributor {
	return mfaFactorsPrivacyExportContributor{devices: true}
}

func (mfaFactorsPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa", ContractID: "identity/mfa/privacy-cut-v1", Version: 1}
}

func (p mfaFactorsPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if ctx == nil {
		return 0, invalidPrivacyTOTPExport()
	}
	tenant, subject, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if projection.ContributorID != p.Descriptor().Owner || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, invalidPrivacyTOTPExport()
	}
	position, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return 0, err
	}
	rows, err := w.Query(ctx, p, privacyTOTPExportAuthoritySQL, string(tenant), string(subject))
	if err != nil {
		return 0, err
	}
	if _, err := readPrivacyTOTPExportAuthority(rows); err != nil {
		return 0, err
	}
	return position, nil
}

// CapturePrivacyExportFragment rechecks the staged cut, then reads the
// factor partitions and, when selected, the devices at it. Only known,
// complete absence is not-applicable.
func (p mfaFactorsPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	zero := kernel.PrivacyExportFragmentCapture{}
	if ctx == nil {
		return zero, invalidPrivacyTOTPExport()
	}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != p.Descriptor().Owner || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		return zero, invalidPrivacyTOTPExport()
	}
	position, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return zero, err
	}
	authorityRows, err := w.Query(ctx, p, privacyTOTPExportAuthoritySQL, string(tenant), string(subject))
	if err != nil {
		return zero, err
	}
	active, err := readPrivacyTOTPExportAuthority(authorityRows)
	if err != nil {
		return zero, err
	}
	installed, err := w.Query(ctx, p, privacyMFAFactorsExportStorageSQL)
	if err != nil {
		return zero, err
	}
	otp, keys, err := readPrivacyMFAFactorsExportStorage(installed)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(ctx, p, privacyMFAFactorsExportProjection(otp, keys), string(tenant), string(subject), int32(privacyTOTPExportMaximumRows+1))
	if err != nil {
		return zero, err
	}
	factors, err := readPrivacyMFAFactorsExportRows(rows)
	if err != nil {
		return zero, err
	}
	var devices []privacyMFADeviceExportRow
	if p.devices {
		deviceRows, err := w.Query(ctx, p, privacyMFADevicesExportProjectionSQL, string(tenant), string(subject), int32(privacyTOTPExportMaximumRows+1))
		if err != nil {
			return zero, err
		}
		if devices, err = readPrivacyMFADevicesExportRows(deviceRows); err != nil {
			return zero, err
		}
	}
	content, exported, err := encodePrivacyMFAFactorsExport(factors, devices)
	if err != nil {
		return zero, err
	}
	defer clear(content)
	if exported == 0 && active != 0 {
		return zero, identity.UnavailableError{}
	}
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(content) == 0 {
		return result, nil
	}
	if err := w.Stage(ctx, p, content); err != nil {
		return zero, err
	}
	result.Classification = identity.PrivacyExportFragmentData
	return result, nil
}

// privacyMFAFactorsExportStorageSQL reports which optional factor storage
// the database holds. A method whose storage is absent has no rows; a
// reference to it is then unmatched and fails.
const privacyMFAFactorsExportStorageSQL = `SELECT pg_catalog.to_regclass('identity_mfa.otp_factors') IS NOT NULL,
 pg_catalog.to_regclass('identity_mfa.security_key_enrollments') IS NOT NULL,pg_catalog.to_regclass('identity_mfa.security_key_factors') IS NOT NULL`

func readPrivacyMFAFactorsExportStorage(rows *kernel.WorkRows) (otp, keys bool, err error) {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return false, false, err
		}
		return false, false, identity.UnavailableError{}
	}
	var enrollments, confirmed bool
	if err := rows.Scan(&otp, &enrollments, &confirmed); err != nil {
		return false, false, err
	}
	if rows.Next() {
		return false, false, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return false, false, err
	}
	return privacyMFAFactorsExportStorage(otp, enrollments, confirmed)
}

// privacyMFAFactorsExportStorage decides the readable methods. Security-key
// enrollments without their confirmed-factor table would hide pending keys
// behind the removed-key skip, so that storage is refused.
func privacyMFAFactorsExportStorage(otp, enrollments, confirmed bool) (bool, bool, error) {
	if enrollments != confirmed {
		return false, false, identity.UnavailableError{}
	}
	return otp, enrollments, nil
}

// privacyMFAFactorsExportProjection selects the projection over the
// installed storage, leaving an absent method's partition empty.
func privacyMFAFactorsExportProjection(otp, keys bool) string {
	sql := privacyMFAFactorsExportProjectionSQL
	if !otp {
		sql = strings.Replace(sql, privacyMFAFactorsExportOTPSQL, privacyMFAFactorsExportEmptySQL, 1)
	}
	if !keys {
		sql = strings.Replace(sql, privacyMFAFactorsExportKeysSQL, privacyMFAFactorsExportEmptySQL, 1)
	}
	return sql
}

const privacyMFAFactorsExportEmptySQL = `SELECT NULL::text,NULL::text,NULL::timestamptz,NULL::text WHERE false`

const privacyMFAFactorsExportOTPSQL = `SELECT o.factor_id,'otp'::text,o.created_at,COALESCE(to_jsonb(o)->>'label','') FROM identity_mfa.otp_factors o
 WHERE o.tenant_id=$1 AND o.user_id=$2 ORDER BY o.factor_id LIMIT $3::integer`

const privacyMFAFactorsExportKeysSQL = `SELECT e.factor_id,'security-key'::text,e.created_at,COALESCE(to_jsonb(f)->>'label','') FROM identity_mfa.security_key_enrollments e
 LEFT JOIN identity_mfa.security_key_factors f ON f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id
 WHERE e.tenant_id=$1 AND e.user_id=$2 ORDER BY e.factor_id LIMIT $3::integer`

// Each native partition and the references are bounded before joining, and
// the FULL JOIN keeps a native row without its reference and a reference
// without its native row, so neither can silently disappear. No state,
// expiry or erasure predicate hides retained rows. Labels are read through
// the row's JSON, so one statement serves before and after the label columns
// exist. A security key's creation time is its enrollment's; its label is
// its confirmed factor's.
const privacyMFAFactorsExportProjectionSQL = `WITH refs AS (
 SELECT factor_id,method FROM identity_mfa.factor_references
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id LIMIT $3::integer
), totp AS (
 SELECT t.factor_id,'totp'::text AS method,t.created_at,COALESCE(to_jsonb(t)->>'label','') AS label FROM identity_mfa.totp_factors t
 WHERE t.tenant_id=$1 AND t.user_id=$2 ORDER BY t.factor_id LIMIT $3::integer
), otp AS (
 ` + privacyMFAFactorsExportOTPSQL + `
), keys AS (
 ` + privacyMFAFactorsExportKeysSQL + `
), native AS (
 SELECT * FROM totp UNION ALL SELECT * FROM otp UNION ALL SELECT * FROM keys
)
SELECT COALESCE(r.factor_id,''),COALESCE(r.method,''),COALESCE(n.factor_id,''),COALESCE(n.method,''),n.created_at,COALESCE(n.label,'')
 FROM refs r FULL JOIN native n USING(factor_id)
 ORDER BY COALESCE(r.factor_id,n.factor_id) COLLATE "C" LIMIT $3::integer`

type privacyMFAFactorsExportRow struct {
	referenceID, referenceMethod, factorID, method, label string
	createdAt                                             pgtype.Timestamptz
}

func readPrivacyMFAFactorsExportRows(rows *kernel.WorkRows) ([]privacyMFAFactorsExportRow, error) {
	defer rows.Close()
	var selected []privacyMFAFactorsExportRow
	for rows.Next() {
		if len(selected) == privacyTOTPExportMaximumRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyMFAFactorsExportRow
		var created *time.Time
		if err := rows.Scan(&row.referenceID, &row.referenceMethod, &row.factorID, &row.method, &created, &row.label); err != nil {
			return nil, err
		}
		if created != nil {
			row.createdAt = pgtype.Timestamptz{Time: *created, Valid: true}
		}
		selected = append(selected, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return selected, nil
}

// portableMFAFactorExportRow is one exported factor or device. A factor
// always carries its label, empty when it has none; a device has none.
type portableMFAFactorExportRow struct {
	ID        string  `json:"id"`
	Kind      string  `json:"kind"`
	CreatedAt string  `json:"created_at"`
	Label     *string `json:"label,omitempty"`
}

// encodePrivacyMFAFactorsExport validates every joined row and returns the
// portable content and how many rows it exports. A removed security key
// leaves only its reference and exports nothing; any other unmatched row,
// an invalid ID, timestamp or label, or a duplicate fails.
func encodePrivacyMFAFactorsExport(factors []privacyMFAFactorsExportRow, devices []privacyMFADeviceExportRow) ([]byte, int, error) {
	if len(factors) > privacyTOTPExportMaximumRows || len(devices) > privacyTOTPExportMaximumRows-len(factors) {
		return nil, 0, identity.UnavailableError{}
	}
	var projected []portableMFAFactorExportRow
	stamp := func(t pgtype.Timestamptz) (string, bool) {
		at := t.Time.UTC()
		if !t.Valid || t.InfinityModifier != pgtype.Finite || at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
			return "", false
		}
		return at.Format(time.RFC3339Nano), true
	}
	previous := ""
	for _, row := range factors {
		if _, err := identity.ParseCommandID(row.referenceID); err != nil || row.referenceID <= previous {
			return nil, 0, identity.UnavailableError{}
		}
		previous = row.referenceID
		if row.referenceMethod == "security-key" && row.factorID == "" && row.method == "" && !row.createdAt.Valid {
			continue
		}
		at, ok := stamp(row.createdAt)
		if !ok || row.factorID != row.referenceID || row.method != row.referenceMethod || row.method != "totp" && row.method != "otp" && row.method != "security-key" || len(row.label) > 128 {
			return nil, 0, identity.UnavailableError{}
		}
		label := row.label
		projected = append(projected, portableMFAFactorExportRow{ID: row.factorID, Kind: row.method, CreatedAt: at, Label: &label})
	}
	previous = ""
	for _, row := range devices {
		if _, err := identity.ParseCommandID(row.id); err != nil || row.id <= previous || !row.matched {
			return nil, 0, identity.UnavailableError{}
		}
		at, ok := stamp(row.issuedAt)
		if !ok {
			return nil, 0, identity.UnavailableError{}
		}
		projected = append(projected, portableMFAFactorExportRow{ID: row.id, Kind: "trusted-device", CreatedAt: at})
		previous = row.id
	}
	if len(projected) == 0 {
		return nil, 0, nil
	}
	sort.Slice(projected, func(i, j int) bool { return projected[i].ID < projected[j].ID })
	for i := 1; i < len(projected); i++ {
		if projected[i-1].ID == projected[i].ID {
			return nil, 0, identity.UnavailableError{}
		}
	}
	content, err := json.Marshal(projected)
	if err != nil {
		return nil, 0, identity.UnavailableError{}
	}
	return content, len(projected), nil
}
