package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ProviderAuthorityMigrationSource installs the generic social-provider
// authority in an existing OAuth schema. Apply after MigrationSource and
// before enabling live connection authority. Existing providers need explicit
// trusted registration; an absent row never conveys authority. There is no
// backfill, rewrite of existing tables, or destructive downgrade.
type ProviderAuthorityMigrationSource struct {
	Schema  string
	Version migrations.Version
}

func (s ProviderAuthorityMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !providerAuthoritySchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, providerAuthorityInvalid()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(providerAuthoritySchemaSQL, "@schema@", rpQuotedSchema(s.Schema))
	step, err := migrations.NewMigration(s.Version, "identity_oauth_provider_authority", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

func providerAuthoritySchema(schema string) bool { return schema != "audit" && rpSchemaName(schema) }

const providerAuthoritySchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.provider_authorities (
 tenant_id identity.directory_id NOT NULL,
 provider_id text COLLATE "C" NOT NULL CHECK(provider_id ~ '^[a-z0-9_-]{1,128}$'),
 version identity.version NOT NULL,
 profile_version identity.version NOT NULL,
 enabled boolean NOT NULL,
 previous_version numeric NOT NULL CHECK(scale(previous_version)=0 AND previous_version>=0 AND previous_version<version),
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{22}$'),
 command_actor identity.directory_id NOT NULL,
 PRIMARY KEY(tenant_id,provider_id)
);`

// ProviderAuthorityOneTapProfileMigrationSource adds the One Tap popup
// credential-profile claim to provider_authorities, in two forward steps: a
// nullable column with its CHECK added NOT VALID, then a separate validation.
// Existing rows stay unclaimed; the first selecting popup start claims its
// row. Install it after ProviderAuthorityMigrationSource and before any One
// Tap start selecting a ProviderAuthority serves traffic. There is no backfill,
// rewrite or destructive downgrade.
type ProviderAuthorityOneTapProfileMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
}

// Load returns the two transactional steps without I/O.
func (s ProviderAuthorityOneTapProfileMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !providerAuthoritySchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, providerAuthorityInvalid()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := rpQuotedSchema(s.Schema)
	add, err := migrations.NewMigration(s.Version, "identity_oauth_provider_authority_onetap_profile", migrations.TransactionModeDefault,
		strings.ReplaceAll(providerAuthorityOneTapProfileSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_oauth_provider_authority_onetap_profile_valid", migrations.TransactionModeDefault,
		strings.ReplaceAll(providerAuthorityOneTapProfileValidateSQL, "@schema@", schema), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{add, validate}, nil
}

// A nullable column without a default is a metadata change, and a NOT VALID
// CHECK skips the scan; both hold the brief lock under the bounded timeout.
const providerAuthorityOneTapProfileSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.provider_authorities ADD COLUMN onetap_popup_profile text COLLATE "C";
ALTER TABLE @schema@.provider_authorities ADD CONSTRAINT provider_authorities_onetap_popup_profile
 CHECK(onetap_popup_profile IN ('google','signed-assertion')) NOT VALID;`

const providerAuthorityOneTapProfileValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.provider_authorities VALIDATE CONSTRAINT provider_authorities_onetap_popup_profile;`
