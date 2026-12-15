package reference

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ReferenceSchemaGenerateRequest selects 1..128 unique configured owner IDs,
// each at most 128 bytes, with exactly one positive existing native target per
// owner. TargetVersions has no duplicate owners and may not name unselected
// owners. Neither empty input nor zero version means "all" or "latest".
// Caller-owned slices must not be mutated concurrently with generation.
type ReferenceSchemaGenerateRequest struct {
	Modules        []ModuleID
	TargetVersions []ModuleVersion
}

// SchemaArtifact contains exact upstream-owned forward SQL, not an applied
// schema snapshot or executable migration plan. MigrationID is the native
// decimal version followed by "_" and its native name. SourceDigest identifies
// the complete physical history, so a migration identity is scoped by that
// digest, not only Module and MigrationID. SQL contains no added transaction
// directives, interpolated values or generated wrappers. Native transaction
// mode, checksum, version, SQL and source identity bind ArtifactDigest.
type SchemaArtifact struct {
	Module         string
	MigrationID    string
	SQL            string
	SourceDigest   [32]byte
	ArtifactDigest [32]byte
}

// ReferenceSchemaGenerateResult owns a detached artifact slice. Its strings
// and digests are immutable values; modifying this result cannot affect the
// selected source or another result. Treat artifacts as immutable when sharing
// them. There are at most 4096 artifacts, each SQL at most 1 MiB, and all SQL
// together at most migrations.MaxMigrationSourceBytes (16 MiB).
type ReferenceSchemaGenerateResult struct{ Artifacts []SchemaArtifact }

// ReferenceSchemaGenerate exports the selected immutable native sources
// without consulting a connection, ledger, readiness, or installed version.
// It performs no apply, SQL synthesis, network/database operations or callbacks.
// The caller's context bounds source loading and export; cancellation returns
// no partial result. Zero stores or malformed/unsupported targets are invalid;
// source failures are redacted. This does not extend the StoreSet's lifetime.
//
// Artifacts retain physical catalog order and native step order. Each selected
// owner's steps up to its exact target are included across that owner's
// histories, including native-execution-only steps. Other owners are not
// implicitly added; this source export does not assert that a selection is an
// executable prerequisite-complete migration plan. Input order has no effect.
func (s StoreSet) ReferenceSchemaGenerate(ctx context.Context, req ReferenceSchemaGenerateRequest) (ReferenceSchemaGenerateResult, error) {
	if ctx == nil || s.state == nil {
		return ReferenceSchemaGenerateResult{}, identity.InvalidInputError{Field: "reference_schema_generate"}
	}
	if err := schemaGenerateContextError(ctx); err != nil {
		return ReferenceSchemaGenerateResult{}, err
	}
	targets, err := schemaGenerateTargets(req)
	if err != nil {
		return ReferenceSchemaGenerateResult{}, err
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		if err := schemaGenerateContextError(ctx); err != nil {
			return ReferenceSchemaGenerateResult{}, err
		}
		return ReferenceSchemaGenerateResult{}, identity.UnavailableError{}
	}
	count, err := validateSchemaGeneration(ctx, catalog, targets)
	if err != nil {
		return ReferenceSchemaGenerateResult{}, err
	}
	result := ReferenceSchemaGenerateResult{Artifacts: make([]SchemaArtifact, 0, count)}
	for _, history := range catalog {
		var sourceDigest [32]byte
		digested := false
		for _, native := range history.history {
			if err := schemaGenerateContextError(ctx); err != nil {
				return ReferenceSchemaGenerateResult{}, err
			}
			owner := history.owners[native.Version()]
			target, selected := targets[owner]
			if !selected || uint64(native.Version()) > target {
				continue
			}
			if !digested {
				sourceDigest = migrationSourceDigest(history)
				digested = true
			}
			artifact := SchemaArtifact{
				Module: string(owner), MigrationID: schemaMigrationID(native),
				SQL: native.UpSQL(), SourceDigest: sourceDigest,
			}
			artifact.ArtifactDigest = schemaArtifactDigest(artifact, native)
			result.Artifacts = append(result.Artifacts, artifact)
		}
	}
	if err := schemaGenerateContextError(ctx); err != nil {
		return ReferenceSchemaGenerateResult{}, err
	}
	return result, nil
}

func schemaGenerateTargets(req ReferenceSchemaGenerateRequest) (map[ModuleID]uint64, error) {
	if len(req.Modules) == 0 || len(req.Modules) > 128 || len(req.TargetVersions) != len(req.Modules) {
		return nil, identity.InvalidInputError{Field: "reference_schema_selection"}
	}
	targets := make(map[ModuleID]uint64, len(req.Modules))
	for _, owner := range req.Modules {
		if len(owner) == 0 || len(owner) > 128 {
			return nil, identity.InvalidInputError{Field: "reference_schema_modules"}
		}
		if _, duplicate := targets[owner]; duplicate {
			return nil, identity.InvalidInputError{Field: "reference_schema_modules"}
		}
		targets[owner] = 0
	}
	for _, target := range req.TargetVersions {
		owner := ModuleID(target.Module)
		version, selected := targets[owner]
		if !selected || version != 0 || target.Version == 0 {
			return nil, identity.InvalidInputError{Field: "reference_schema_targets"}
		}
		targets[owner] = target.Version
	}
	return targets, nil
}

// The retained schema-generate contract sets the per-artifact/count limits.
// Reuse the native migration source's aggregate byte budget across the complete
// result instead of multiplying its bound by every selected physical history.
// Validate the full selection before allocating or appending result artifacts.
func validateSchemaGeneration(ctx context.Context, catalog []migrationHistory, targets map[ModuleID]uint64) (int, error) {
	found := make(map[ModuleID]bool, len(targets))
	count, sqlBytes := 0, 0
	for _, history := range catalog {
		for _, native := range history.history {
			if err := schemaGenerateContextError(ctx); err != nil {
				return 0, err
			}
			owner := history.owners[native.Version()]
			target, selected := targets[owner]
			if !selected || uint64(native.Version()) > target {
				continue
			}
			if uint64(native.Version()) == target {
				found[owner] = true
			}
			if native.Version() == 0 || len(schemaMigrationID(native)) > 128 || len(native.UpSQL()) == 0 || len(native.UpSQL()) > 1<<20 {
				return 0, identity.InvalidInputError{Field: "reference_schema_artifact"}
			}
			if count == 4096 || len(native.UpSQL()) > migrations.MaxMigrationSourceBytes-sqlBytes {
				return 0, identity.InvalidInputError{Field: "reference_schema_budget"}
			}
			count++
			sqlBytes += len(native.UpSQL())
		}
	}
	for owner := range targets {
		if !found[owner] {
			return 0, identity.InvalidInputError{Field: "reference_schema_target"}
		}
	}
	if err := schemaGenerateContextError(ctx); err != nil {
		return 0, err
	}
	return count, nil
}

func schemaMigrationID(native migrations.Migration) string {
	return strconv.FormatUint(uint64(native.Version()), 10) + "_" + native.Name()
}

func schemaArtifactDigest(artifact SchemaArtifact, native migrations.Migration) [32]byte {
	digest := newMigrationDigest("schema-artifact")
	digest.digest(artifact.SourceDigest)
	digest.string(artifact.Module)
	digest.string(artifact.MigrationID)
	digest.number(uint64(native.Version()))
	digest.number(uint64(native.TransactionMode()))
	digest.string(native.Checksum().String())
	digest.string(artifact.SQL)
	return digest.sum()
}

func schemaGenerateContextError(ctx context.Context) error {
	switch ctx.Err() {
	case nil:
		return nil
	case context.Canceled:
		return identity.CancelledError{}
	case context.DeadlineExceeded:
		return identity.DeadlineExceededError{}
	default:
		return identity.UnavailableError{}
	}
}
