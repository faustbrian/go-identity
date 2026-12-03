package postgres

import (
	"context"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
)

// Match the native complete live-account partition bound in ListAccounts and
// ApplyAccountLink. One extra selected row detects overflow rather than truncation.
const maximumPrivacyExportOAuthAccounts = 100

type privacyOAuthAccountExportContributor struct{}

var _ PrivacyExportStagedContributor = privacyOAuthAccountExportContributor{}

// NewOAuthAccountPrivacyExportContributor opts into the identity/oauth staged
// V1 account projection. It exports only the persisted opaque ID and provider
// of live accounts associated with an identity/oauth-owned provider credential.
// Disabled credentials still classify their live account; enterprise and
// unassociated accounts are excluded. Subjects, issuers, credentials, token
// material and internal versions are never selected. Native account storage has
// no creation timestamp, so none is synthesized.
//
// Use only for the explicitly qualified native tracked cohort: every selected
// account and credential-association writer must participate in lifecycle-position
// tracking under the same original user lock. Installing the position schema or
// observing a positive position does not qualify previously untracked history.
// The immutable value supports concurrent invocations with separate serial-use
// Work handles. It supplies no worker, transport or whole-export activation.
// Apply OAuthAccountPrivacyExportMigrationSource with the native migration
// Runner before enabling this contributor; its account-scoped covering index
// prevents retained credential associations from becoming a subject-history scan.
func NewOAuthAccountPrivacyExportContributor() privacyOAuthAccountExportContributor {
	return privacyOAuthAccountExportContributor{}
}

func (privacyOAuthAccountExportContributor) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/oauth", ContractID: "identity/oauth/privacy-cut-v1", Version: 1}
}

// CapturePrivacyExportCut reads the positive tracked subject frontier under
// the original admission's user lock. Missing tracking is unavailable, including
// for an empty account selection; timestamps and aggregate versions are not cuts.
func (p privacyOAuthAccountExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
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

// The persisted credential owner distinguishes social OAuth from enterprise
// accounts in the shared identity.accounts relation. The two LATERAL LIMITs
// preserve account-driven membership probes and one row per account: the
// unfenced EXISTS form scanned both complete owner relations in the populated
// export plan fixture despite the output cap. The additive account-scoped index
// supports association lookup; the credential primary key supplies its exact
// probe. enabled is deliberately not an ownership predicate. Scope never comes
// from provider names or absent tokens.
// Keep the admitted tenant/user parameters visible at both levels: correlating
// those known values through outer rows hid the dense partition statistics and
// chose a subject-history PK/filter scan in the populated plan regression.
const privacyOAuthAccountProjectionSQL = `SELECT a.account_id,a.provider
 FROM identity.accounts a
 JOIN LATERAL (
  SELECT 1 FROM identity.account_credentials m
  JOIN LATERAL (
   SELECT 1 FROM identity.credential_references c
   WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.credential_id=m.credential_id
    AND c.kind=$3::smallint AND c.owner='identity/oauth'
   LIMIT 1
  ) credential ON true
  WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.account_id=a.account_id
  LIMIT 1
 ) owned ON true
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.linked
 ORDER BY a.account_id LIMIT $4::integer`

// CapturePrivacyExportFragment independently compares the bound positive
// frontier before reading or staging portable account metadata. The qualified
// native writers retain the same original user lock through terminal position
// advancement. A changed frontier fails rather than mixing a mutable current
// read with an earlier cut or claiming not-applicable.
func (p privacyOAuthAccountExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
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
	rows, err := w.Query(ctx, p, privacyOAuthAccountProjectionSQL, string(tenant), string(subject), int16(identity.CredentialProvider), int32(maximumPrivacyExportOAuthAccounts+1))
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	records := make([]privacyOAuthAccountExportRow, 0)
	for rows.Next() {
		if len(records) == maximumPrivacyExportOAuthAccounts {
			return zero, identity.UnavailableError{}
		}
		var record privacyOAuthAccountExportRow
		if err := rows.Scan(&record.id, &record.provider); err != nil {
			return zero, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	content, err := encodePrivacyOAuthAccountExport(records)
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

type privacyOAuthAccountExportRow struct {
	id, provider string
}

type privacyOAuthAccountPortableV1 struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
}

func encodePrivacyOAuthAccountExport(rows []privacyOAuthAccountExportRow) ([]byte, error) {
	if len(rows) > maximumPrivacyExportOAuthAccounts {
		return nil, identity.UnavailableError{}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	records := make([]privacyOAuthAccountPortableV1, 0, len(rows))
	for i, row := range rows {
		if _, err := identity.ParseAccountID(row.id); err != nil || i > 0 && row.id <= rows[i-1].id {
			return nil, identity.UnavailableError{}
		}
		// Account IDs and providers use the same native directory-ID structure
		// (Account.Validate); parsing preserves the persisted case and bytes.
		if _, err := identity.ParseAccountID(row.provider); err != nil {
			return nil, identity.UnavailableError{}
		}
		records = append(records, privacyOAuthAccountPortableV1{ID: row.id, Provider: row.provider})
	}
	return json.Marshal(records)
}
