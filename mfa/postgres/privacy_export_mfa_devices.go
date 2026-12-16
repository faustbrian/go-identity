package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type mfaDevicesPrivacyExportContributor struct{}

var _ kernel.PrivacyExportStagedContributor = mfaDevicesPrivacyExportContributor{}

// NewMFADevicesPrivacyExportContributor selects one combined native TOTP and
// trusted-device staged V1 projection for identity/mfa, instead of the TOTP-only
// contributor. The two profiles have the same owner/contract and must not both
// be selected. Existing TOTP-only behavior and default selection are unchanged.
//
// Use only for a native cohort whose relevant writers have always selected
// lifecycle-position tracking. A positive frontier does not qualify imported
// or previously untracked history. Native factor/reference, recovery, original
// trusted-device issuance and immutable-identity revocation histories must be
// installed, together with PrivacyExportTrustedDeviceSubjectMigrationSource's
// nonpartial trusted-device subject/device index.
// No migration, backfill, history qualification or whole-export admission is
// performed by this constructor.
//
// The projection includes all retained states and expiries, preserving each
// persisted opaque ID and original creation/issuance instant. It does not select
// names, secrets, digests, tokens, sessions or authentication payloads. Missing
// original custody, unmatched factors, duplicate IDs and more than 100 combined
// rows fail closed. Only known complete absence is not-applicable.
//
// The immutable value borrows the original bounded Work, owning no pool,
// transaction, goroutine or callback. Independent invocations may overlap.
func NewMFADevicesPrivacyExportContributor() mfaDevicesPrivacyExportContributor {
	return mfaDevicesPrivacyExportContributor{}
}

func (mfaDevicesPrivacyExportContributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa", ContractID: "identity/mfa/privacy-cut-v1", Version: 1}
}

func (p mfaDevicesPrivacyExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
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

func (p mfaDevicesPrivacyExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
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
	// The original kernel tenant lock orders native writers through terminal
	// lifecycle advancement. Issue and rotation also require actual same-Work
	// session issuance, which attributes anonymous completion to its real user.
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
	factors, err := readPrivacyTOTPExportRows(rows)
	if err != nil {
		return zero, err
	}
	if len(factors) == 0 && active != 0 {
		return zero, identity.UnavailableError{}
	}
	deviceRows, err := w.Query(ctx, p, privacyMFADevicesExportProjectionSQL, string(tenant), string(subject), int32(privacyTOTPExportMaximumRows+1))
	if err != nil {
		return zero, err
	}
	devices, err := readPrivacyMFADevicesExportRows(deviceRows)
	if err != nil {
		return zero, err
	}
	content, err := encodePrivacyMFADevicesExport(factors, devices)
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

// Bound the complete all-state subject partition before point-checking its
// native factor/reference and retained original command. Never inner-join or
// filter away unproved rows. No state, expiry or payload-erasure predicate may
// hide retained portable metadata. The nonpartial subject/device index is an
// explicit installation prerequisite; the active-only revoke index is not one.
// A rotated predecessor keeps its own issuing command; a successor has the
// consuming use command. Neither current revocation attribution nor the native
// factor's current state/version replaces either retained original.
const privacyMFADevicesExportProjectionSQL = `WITH selected AS MATERIALIZED (
 SELECT tenant_id,user_id,device_id,issued_at,factor_id,issuing_purpose,issuing_command_id
 FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2
 ORDER BY device_id LIMIT $3::integer
)
SELECT d.device_id,d.issued_at,EXISTS(
 SELECT 1 FROM identity_mfa.totp_factors t
 JOIN identity_mfa.factor_references r USING(tenant_id,user_id,factor_id)
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(d.tenant_id,d.issuing_purpose,d.issuing_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE (t.tenant_id,t.user_id,t.factor_id)=(d.tenant_id,d.user_id,d.factor_id)
 AND r.method='totp' AND d.issuing_purpose IN('identity.mfa.totp-verify','identity.mfa.trusted-device-use')
 AND c.state='committed' AND c.terminal_class='committed' AND NOT k.retired
)
 FROM selected d ORDER BY d.device_id`
