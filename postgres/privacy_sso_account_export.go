package postgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

type privacySSOAccountExportContributor struct{}

var _ PrivacyExportStagedContributor = privacySSOAccountExportContributor{}

// NewSSOAccountPrivacyExportContributor selects the sso/privacy-cut-v1 native
// staged account projection. Only linked accounts with exclusively SSO-owned
// CredentialProvider associations are exported, as persisted opaque IDs and
// portable sso.oidc.v1, sso.oauth2.v1 or sso.saml.v1 hashed namespaces. Disabled
// references still establish ownership. Issuers, provider subjects, credentials,
// token data and timestamps are neither selected nor synthesized.
//
// This profile requires a qualified native tracked cohort: every account and
// association writer must retain the original subject lock and advance its
// lifecycle position. Neither installing tracking nor a positive position
// qualifies imported history. A native nonreserved data-only link is excluded;
// an unassociated reserved SSO namespace, mixed owner or unsupported association
// fails closed, including when no SSO rows could otherwise be selected. Apply
// OAuthAccountPrivacyExportMigrationSource before enabling this profile; its
// account-scoped covering index also serves these same native relations.
//
// The immutable value supports concurrent calls with separate serial-use Work.
// It supplies no worker, public transport or whole-export activation.
func NewSSOAccountPrivacyExportContributor() privacySSOAccountExportContributor {
	return privacySSOAccountExportContributor{}
}

func (privacySSOAccountExportContributor) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso", ContractID: "sso/privacy-cut-v1", Version: 1}
}

func (p privacySSOAccountExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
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

// Classify every bounded live account before claiming absence. Provider labels
// cannot establish ownership, and an OAuth+SSO association would overlap the
// social projection. The account-driven index probes retain both admitted
// subject parameters rather than scanning retained subject credential history.
// Native readLoginMethods caps a complete method partition at 128; the extra
// association detects unsupported storage instead of silently truncating it.
const privacySSOAccountProjectionSQL = `SELECT a.account_id,a.provider,
 owned.associations,owned.sso,owned.oauth,owned.unsupported
 FROM identity.accounts a
 CROSS JOIN LATERAL (
  SELECT count(*)::integer AS associations,
   coalesce(bool_or(link.kind=$3::smallint AND link.owner='sso'),false) AS sso,
   coalesce(bool_or(link.kind=$3::smallint AND link.owner='identity/oauth'),false) AS oauth,
   coalesce(bool_or(link.kind IS NULL OR link.kind<>$3::smallint OR link.owner NOT IN ('sso','identity/oauth')),false) AS unsupported
  FROM (
   SELECT credential.kind,credential.owner FROM identity.account_credentials m
   LEFT JOIN LATERAL (
    SELECT c.kind,c.owner FROM identity.credential_references c
    WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.credential_id=m.credential_id
    LIMIT 1
   ) credential ON true
   WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.account_id=a.account_id
   LIMIT 129
  ) link
 ) owned
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.linked
 ORDER BY a.account_id LIMIT $4::integer`

func (p privacySSOAccountExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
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
	rows, err := w.Query(ctx, p, privacySSOAccountProjectionSQL, string(tenant), string(subject), int16(identity.CredentialProvider), int32(maximumPrivacyExportOAuthAccounts+1))
	if err != nil {
		return zero, err
	}
	records := make([]privacySSOAccountExportRow, 0)
	for rows.Next() {
		if len(records) == maximumPrivacyExportOAuthAccounts {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		var row privacySSOAccountExportRow
		if err := rows.Scan(&row.id, &row.provider, &row.associations, &row.sso, &row.oauth, &row.unsupported); err != nil {
			rows.Close()
			return zero, err
		}
		records = append(records, row)
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		return zero, readErr
	}
	content, err := encodePrivacySSOAccountExport(records)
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

type privacySSOAccountExportRow struct {
	id, provider            string
	associations            int32
	sso, oauth, unsupported bool
}

func encodePrivacySSOAccountExport(rows []privacySSOAccountExportRow) ([]byte, error) {
	if len(rows) > maximumPrivacyExportOAuthAccounts {
		return nil, identity.UnavailableError{}
	}
	selected := make([]privacyOAuthAccountExportRow, 0, len(rows))
	for i, row := range rows {
		if _, err := identity.ParseAccountID(row.id); err != nil || i > 0 && row.id <= rows[i-1].id {
			return nil, identity.UnavailableError{}
		}
		if _, err := identity.ParseAccountID(row.provider); err != nil {
			return nil, identity.UnavailableError{}
		}
		if row.associations == 0 {
			// AccountLinkChange.Method=nil is a supported native data-only link.
			// Native SSO link/JIT writers and linked protocol lookups instead
			// require their reserved sso.* namespace and credential association.
			// In this qualified tracked cohort only, exclude the former without
			// treating an unassociated reserved/legacy SSO row as ordinary data.
			if row.sso || row.oauth || row.unsupported || strings.HasPrefix(row.provider, "sso.") {
				return nil, identity.UnavailableError{}
			}
			continue
		}
		if row.associations < 0 || row.associations > 128 || row.unsupported || row.sso == row.oauth {
			return nil, identity.UnavailableError{}
		}
		if !row.sso {
			continue
		}
		if !privacySSOAccountPortableProvider(row.provider) {
			return nil, identity.UnavailableError{}
		}
		selected = append(selected, privacyOAuthAccountExportRow{id: row.id, provider: row.provider})
	}
	return encodePrivacyOAuthAccountExport(selected)
}

func privacySSOAccountPortableProvider(provider string) bool {
	for _, prefix := range [...]string{"sso.oidc.v1.", "sso.oauth2.v1.", "sso.saml.v1."} {
		digest, match := strings.CutPrefix(provider, prefix)
		if !match || len(digest) != 64 {
			continue
		}
		for i := range len(digest) {
			if !(digest[i] >= '0' && digest[i] <= '9' || digest[i] >= 'a' && digest[i] <= 'f') {
				return false
			}
		}
		return true
	}
	return false
}
