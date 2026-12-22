package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// HIBP mutations bind the kernel directory authority observed at Prepare into
// the immutable command, and Work requires the same enabled tenant and global
// versions again. A tenant disabled, restored or epoch-advanced after Prepare
// is refused inside the original Work instead of mutating its profile.
const (
	hibpDirectoryAuthorityField = "hibp.directory-authority"
	hibpDirectoryGlobalField    = "hibp.directory-global-version"
	hibpDirectoryTenantField    = "hibp.directory-tenant-version"
)

// currentHIBPDirectory reads the exact tenant's kernel directory authority.
// Missing scope is Forbidden, as is a disabled tenant; no default is created.
func currentHIBPDirectory(ctx context.Context, repository *kernel.Repository, global string, tenant identity.TenantID) (kernel.DirectoryAuthorityAdmission, error) {
	query := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: global, TenantID: tenant}
	record, err := repository.GetDirectoryAuthority(ctx, query)
	if err != nil {
		return kernel.DirectoryAuthorityAdmission{}, err
	}
	if !record.Enabled {
		return kernel.DirectoryAuthorityAdmission{}, identity.ForbiddenError{}
	}
	return kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: record.GlobalVersion, TenantVersion: record.TenantVersion}, nil
}

func hibpDirectoryFields(d kernel.DirectoryAuthorityAdmission) []identity.FeatureField {
	return []identity.FeatureField{
		textField(hibpDirectoryAuthorityField, d.Query.GlobalAuthorityID),
		uintField(hibpDirectoryGlobalField, d.GlobalVersion),
		uintField(hibpDirectoryTenantField, d.TenantVersion),
	}
}

func validHIBPDirectory(d kernel.DirectoryAuthorityAdmission, tenant identity.TenantID) bool {
	return d.Query.TenantID == tenant && d.Query.Validate() == nil && d.GlobalVersion > 0 && d.TenantVersion > 0
}

// decodeHIBPDirectoryField reports whether f is a directory field and, if so,
// whether it was valid. Each field must appear exactly once.
func decodeHIBPDirectoryField(f identity.FeatureField, d *kernel.DirectoryAuthorityAdmission) (bool, bool) {
	switch f.Name {
	case hibpDirectoryAuthorityField:
		if f.Value.Kind != identity.FeatureText || d.Query.GlobalAuthorityID != "" {
			return true, false
		}
		d.Query.GlobalAuthorityID = f.Value.Text
		return true, f.Value.Text != ""
	case hibpDirectoryGlobalField:
		if f.Value.Kind != identity.FeatureUint64 || d.GlobalVersion != 0 {
			return true, false
		}
		d.GlobalVersion = f.Value.Uint64
		return true, f.Value.Uint64 > 0
	case hibpDirectoryTenantField:
		if f.Value.Kind != identity.FeatureUint64 || d.TenantVersion != 0 {
			return true, false
		}
		d.TenantVersion = f.Value.Uint64
		return true, f.Value.Uint64 > 0
	}
	return false, false
}
