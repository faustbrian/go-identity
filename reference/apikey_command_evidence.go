package reference

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// APIKeyCommandEvidenceMigrationNamespace owns the API-key command-evidence
// history: the commit-time column that ages command and verification-attempt
// evidence, then its concurrent age index. Apply
// APIKeyCommandEvidenceMigrationSource with the native runner after
// Reference's plan; startup refuses the selection without it.
const APIKeyCommandEvidenceMigrationNamespace = "identity_api_key_command_evidence"

var apiKeyCommandEvidenceSource = apikeypg.CommandEvidenceMigrationSource{Version: 1, IndexVersion: 2}

// apiKeyCommandEvidenceMigrationCatalog appends both command-evidence steps as
// one native-only ledger. The index builds concurrently outside a transaction,
// so the native runner installs the whole history.
func apiKeyCommandEvidenceMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	steps, err := apiKeyCommandEvidenceSource.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: APIKeyCommandEvidenceMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/apikey/postgres", 2: "identity/apikey/postgres"}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 1, schema: "identity_api_keys", columns: []string{"command_effects.committed_at"}}, {version: 2, schema: "identity_api_keys", tables: []string{"identity_api_keys_command_effects_age"}}},
	}), nil
}

// APIKeyCommandEvidenceMigrationSource returns the native-only API-key
// command-evidence history when APIKeyConfiguration.CommandEvidenceRetention
// is selected.
func (s StoreSet) APIKeyCommandEvidenceMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed {
		return nil, identity.UnavailableError{}
	}
	if owner := s.state.features.apiKeyStorage(); owner == nil || !owner.commandEvidence {
		return nil, identity.UnavailableError{}
	}
	return apiKeyCommandEvidenceSource, nil
}

// PurgeAPIKeyCommandEvidence is the trusted maintenance step that deletes, oldest
// first, at most limit (1..1024) API-key command and verification-attempt
// evidence rows committed more than horizon (apikey/postgres
// MinimumRetryHorizon..MaximumRetryHorizon) ago by database time, and returns
// how many it deleted. It is pool-wide: it covers every tenant, takes no
// tenant, and creates no journal, audit or route. Call it until it returns
// less than limit. Legacy import provenance is never purged. An exact retry of
// a purged command or attempt never runs again; it fails with
// apikey/postgres ErrRetryHorizonExpired, which HTTP answers as 410
// retry_horizon_expired. It refuses without CommandEvidenceRetention, and
// with ErrSchemaNotReady until the history's age index is valid and ready.
func (f FeatureSet) PurgeAPIKeyCommandEvidence(ctx context.Context, horizon time.Duration, limit int) (int64, error) {
	w, done, err := f.state.enterFeature(ctx, false)
	if err != nil {
		return 0, err
	}
	defer done()
	owner := f.state.features.apiKeyStorage()
	if owner == nil || !owner.commandEvidence {
		return 0, identity.InvalidInputError{Field: "reference_api_key_command_evidence"}
	}
	if err := owner.native.CheckCommandEvidenceSchema(w); errors.Is(err, apikey.ErrDenied) {
		return 0, apikeypg.ErrSchemaNotReady
	} else if err != nil {
		return 0, err
	}
	return owner.native.PurgeCommandEvidence(w, horizon, limit)
}

// apiKeyCommandEvidenceReadiness names a missing or unready age index, so an
// operator sees why a selected purge cannot run instead of a generic schema
// failure.
func apiKeyCommandEvidenceReadiness(ctx context.Context, state *storeState) (ReadinessCode, bool) {
	owner := state.features.apiKeyStorage()
	if owner == nil || !owner.commandEvidence {
		return "", true
	}
	if err := owner.native.CheckCommandEvidenceSchema(ctx); errors.Is(err, apikey.ErrDenied) {
		return "api_key_command_evidence_missing", false
	} else if err != nil {
		return "schema_unavailable", false
	}
	return "", true
}
