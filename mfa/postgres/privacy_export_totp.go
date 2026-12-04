package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type totpPrivacyExportContributor struct{}

var _ kernel.PrivacyExportStagedContributor = totpPrivacyExportContributor{}

// NewTOTPPrivacyExportContributor selects the native TOTP-only staged V1
// projection for identity/mfa. It exports every retained TOTP's opaque ID and
// actual creation timestamp, including pending and revoked rows. Names, usage
// times, secrets, envelopes, proofs and recovery material are not selected.
// An OTP/security-key reference or an unmatched native row fails, not disappears.
//
// Use only for a qualified native cohort whose writers have always selected
// lifecycle-position tracking. A positive position or installing its schema
// does not qualify previously untracked/imported history. The native factor,
// factor-reference and recovery histories must be installed. No trusted-device
// authority is supplied or inferred by this TOTP-only profile.
//
// Construction performs no I/O. The immutable value borrows only the supplied
// original Work during each invocation; independent invocations may overlap.
// It opens no transaction, owns no pool or goroutine, and enables no worker,
// route, download or whole-export admission.
func NewTOTPPrivacyExportContributor() totpPrivacyExportContributor {
	return totpPrivacyExportContributor{}
}

func (totpPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa", ContractID: "identity/mfa/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut requires both the original tracked subject frontier
// and known native factor authority. It does not initialize missing authority.
func (p totpPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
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

// CapturePrivacyExportFragment independently rechecks the exact staged cut
// before reading either native partition. The original kernel tenant lock
// serializes native writers through terminal position advancement (kernel
// configureKernelWork); no second lock or mutable-current fallback is needed.
// Only known, complete absence at that cut is not-applicable. Any unsupported,
// unmatched, corrupt or oversized partition fails without staging partial data.
func (p totpPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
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
	rows, err := w.Query(ctx, p, privacyTOTPExportProjectionSQL, string(tenant), string(subject), int32(privacyTOTPExportMaximumRows+1))
	if err != nil {
		return zero, err
	}
	selected, err := readPrivacyTOTPExportRows(rows)
	if err != nil {
		return zero, err
	}
	if len(selected) == 0 && active != 0 {
		return zero, identity.UnavailableError{}
	}
	content, err := encodePrivacyTOTPExport(selected)
	if err != nil {
		return zero, err
	}
	defer clear(content)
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

func invalidPrivacyTOTPExport() error {
	return identity.InvalidInputError{Field: "mfa_privacy_export"}
}

const privacyTOTPExportAuthoritySQL = `SELECT version::text,active_factors
 FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`

// Both inputs use their native (tenant_id,user_id,factor_id) unique indexes.
// Bound each subject partition before joining; the final lookahead can only
// detect overflow, never authorize truncation. FULL JOIN also retains a native
// row with no scoped reference, including a reference owned by another user,
// rather than silently relying on an installed/validated foreign key. State,
// expiry and credential predicates must not hide retained metadata or methods.
const privacyTOTPExportProjectionSQL = `WITH refs AS (
 SELECT factor_id,method FROM identity_mfa.factor_references
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id LIMIT $3::integer
), totp AS (
 SELECT factor_id,created_at FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id LIMIT $3::integer
)
SELECT COALESCE(r.factor_id,''),COALESCE(r.method,''),COALESCE(t.factor_id,''),t.created_at
 FROM refs r FULL JOIN totp t USING(factor_id)
 ORDER BY COALESCE(r.factor_id,t.factor_id) COLLATE "C" LIMIT $3::integer`
