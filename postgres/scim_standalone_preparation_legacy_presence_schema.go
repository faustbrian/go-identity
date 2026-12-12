package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SCIMStandalonePreparationLegacyPresenceMigrationSource appends an optional
// tenant-scoped access path for retained native managed standalone PATCH custody
// with unknown connection/profile provenance. Base must contain the exact
// committed disposition and provenance phases; their history and stored rows
// remain unchanged. The known-profile connection index cannot see these rows.
// This index neither annotates historical data nor cuts over legacy writers.
// Its native immutable created_at suffix supports a first-retained seek, not
// connection attribution or record enumeration by the observation API.
//
// Apply before selecting ReadSCIMStandalonePatchLegacyPreparationPresence.
// Its one CREATE INDEX CONCURRENTLY statement runs outside a transaction with
// a finite caller migration budget. It consumes index I/O/storage and can wait
// for older transactions without blocking ordinary reads/writes. On a failed
// or cancelled build, inspect and remove the exact invalid index concurrently
// before retrying; IF NOT EXISTS must not hide an unusable build. Reverting
// code may leave this additive index installed; no destructive down is supplied.
type SCIMStandalonePreparationLegacyPresenceMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns independent forward-only history without I/O. Invalid or
// incomplete composition, source failure and cancellation return no partial list.
func (s SCIMStandalonePreparationLegacyPresenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidRequestKey()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) >= migrations.MaxMigrationFiles || !validSCIMPreparationDispositionHistory(history, s.Version) ||
		!validSCIMPreparationProvenanceHistory(history) {
		return nil, invalidRequestKey()
	}
	for _, step := range history {
		if step.Name() == "identity_scim_standalone_preparation_legacy_presence_index" {
			return nil, invalidRequestKey()
		}
	}
	step, err := migrations.NewMigration(s.Version, "identity_scim_standalone_preparation_legacy_presence_index",
		migrations.TransactionModeNone, scimStandalonePreparationLegacyPresenceIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

// go-scim's native scopedNativeRequestNamespace uses a 32-byte SHA-256 digest
// encoded by base64.RawURLEncoding and the managedPatchNamespaceSuffix. Only
// its canonical 43-character digest alphabet and exact native actor/method/route
// identify this historical population; request-key mappings do not encode a
// legacy connection, so no connection filter or command-journal filter belongs
// here. Unknown provenance is not the absence of retained preparation.
const scimStandalonePreparationLegacyPredicateSQL = `request_preparation_ciphertext IS NOT NULL
 AND request_preparation_identity IS NOT NULL AND request_preparation_erased_by IS NULL
 AND scim_preparation_organization_id IS NULL AND scim_preparation_provider_id IS NULL
 AND scim_preparation_connection_id IS NULL AND scim_preparation_profile IS NULL
 AND scim_preparation_policy_version IS NULL
 AND actor_kind='service-account' AND method='PATCH' AND route_id='identity.scim.user-patch'
 AND namespace ~ '^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$'`

const scimStandalonePreparationLegacyPresenceIndexSQL = `CREATE INDEX CONCURRENTLY identity_scim_preparation_legacy_presence
 ON identity.request_key_mappings(tenant_id,created_at) WHERE ` + scimStandalonePreparationLegacyPredicateSQL + `;`
