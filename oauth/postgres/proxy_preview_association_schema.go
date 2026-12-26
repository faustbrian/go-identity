package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ProxyPreviewAssociationMigrationSource adds the explicitly selected preview
// completion attribution table after ProxyPreviewBindingMigrationSource. It
// scans or rewrites no existing data. The application owns the unused version
// and applies this expansion before selecting RetainAccountAssociation.
type ProxyPreviewAssociationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s ProxyPreviewAssociationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_association_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "identity_oauth_proxy_preview_account_associations", migrations.TransactionModeDefault,
		strings.ReplaceAll(proxyPreviewAssociationSchema, "@schema@", rpQuotedSchema(s.Schema)), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

const proxyPreviewAssociationSchema = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.proxy_preview_account_associations(
 tenant_id identity.directory_id NOT NULL,
 flow_id identity.directory_id NOT NULL,
 origin_command_id bytea NOT NULL CHECK(octet_length(origin_command_id)=16),
 callback_command_id bytea NOT NULL CHECK(octet_length(callback_command_id)=16),
 user_id identity.directory_id NOT NULL,
 account_id identity.directory_id NOT NULL,
 account_version identity.version NOT NULL,
 social_link_version identity.version NOT NULL,
 preparation_generation identity.version NOT NULL,
 PRIMARY KEY(tenant_id,flow_id),
 UNIQUE(tenant_id,origin_command_id),
 UNIQUE(tenant_id,callback_command_id),
 CHECK(origin_command_id<>callback_command_id)
);
`
