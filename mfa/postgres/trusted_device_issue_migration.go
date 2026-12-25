package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TrustedDeviceIssueMigrationSource optionally installs original issuance
// storage after the existing native MFA factor/continuation history. Version
// is allocated permanently in that history. It neither backfills old sessions
// nor enables trusted-device acceptance, rotation or revocation by itself.
// Load is pure, additive, forward-only and safe for independent concurrent use.
type TrustedDeviceIssueMigrationSource struct{ Version migrations.Version }

// Load returns one transactional migration. Existing objects are not adopted;
// malformed configuration denies and cancellation is preserved. The sole
// composition's normal migration runner owns installation and locking.
func (s TrustedDeviceIssueMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "trusted_device_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_trusted_device_issuance", migrations.TransactionModeDefault, trustedDeviceIssueSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// Keep the original account, factor, authority, session and timeline for each
// credential. Cleanup/recovery must not replace its issuance or expiry. Only
// independent domain-separated HMAC output is persisted; delivery custody is
// process-local and cannot be recovered or reminted from this retained record.
// TrustedDevicePolicy uses fixed 24-hour days; elapsed hours avoid timezone/DST
// changes in PostgreSQL's calendar-day arithmetic on timestamptz values.
const trustedDeviceIssueSQL = `CREATE TABLE identity_mfa.trusted_devices(
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 device_id text COLLATE "C" NOT NULL CHECK(device_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND device_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 deployment text COLLATE "C" NOT NULL CHECK(deployment ~ '^[!-~]{1,128}$'),
 state text COLLATE "C" NOT NULL CHECK(state IN('active','revoked')),
 version identity.version NOT NULL,
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 issued_at timestamptz NOT NULL CHECK(isfinite(issued_at)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 factor_id text COLLATE "C" NOT NULL,
 enrollment_version identity.version NOT NULL,
 factor_authority_version identity.version NOT NULL,
 issuing_command_id bytea NOT NULL CHECK(octet_length(issuing_command_id)=16),
 issuing_purpose text COLLATE "C" NOT NULL CHECK(issuing_purpose='identity.mfa.totp-verify'),
 primary_command_id text COLLATE "C" NOT NULL CHECK(primary_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND primary_command_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 continuation_id text COLLATE "C" NOT NULL CHECK(continuation_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND continuation_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 continuation_scope_digest bytea NOT NULL CHECK(octet_length(continuation_scope_digest)=32),
 continuation_version identity.version NOT NULL,
 session_schema text COLLATE "C" NOT NULL CHECK(session_schema ~ '^[a-z_][a-z0-9_]{0,62}$'),
 session_id text COLLATE "C" NOT NULL CHECK(session_id ~ '^[!-~]{1,128}$'),
 session_version identity.version NOT NULL,
 family_id text COLLATE "C" NOT NULL CHECK(family_id ~ '^[!-~]{1,128}$'),
 family_version identity.version NOT NULL,
 session_digest_version bigint NOT NULL CHECK(session_digest_version BETWEEN 1 AND 4294967295),
 session_digest bytea NOT NULL CHECK(octet_length(session_digest)=32),
 session_authority jsonb NOT NULL CHECK(jsonb_typeof(session_authority)='object' AND octet_length(session_authority::text)<=8192),
 PRIMARY KEY(tenant_id,device_id),
 UNIQUE(deployment,tenant_id,user_id,digest_version,digest),
 UNIQUE(tenant_id,issuing_command_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity_mfa.factor_authorities(tenant_id,user_id),
 FOREIGN KEY(tenant_id,factor_id) REFERENCES identity_mfa.totp_factors(tenant_id,factor_id),
 FOREIGN KEY(tenant_id,issuing_purpose,issuing_command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '2160 hours')
);
`
