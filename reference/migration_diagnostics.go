package reference

import "time"

// MigrationStartupMode is a detached, closed startup policy, not an observed
// migration outcome. The zero value means no diagnostic observation.
type MigrationStartupMode string

const (
	// MigrationStartupNoAutomaticApply means the constructed server cannot
	// apply migrations on startup. It does not assert that a check has run.
	MigrationStartupNoAutomaticApply MigrationStartupMode = "no_automatic_apply"
)

// MigrationDiagnostics reports the actual configured migration execution bounds
// of the constructed store graph. It retains neither the apply policy itself
// nor any execution authority, migration history or readiness result.
type MigrationDiagnostics struct {
	StartupMode MigrationStartupMode
	// OperationTimeout bounds Check, Plan and Apply execution, independently
	// of Apply's cleanup budget.
	OperationTimeout time.Duration
	// ExplicitApplySelected indicates that offline Apply was configured. It
	// grants no authority to execute an individual command.
	ExplicitApplySelected bool
	// ApplyLockTimeout and ApplyCleanupTimeout are present only when explicit
	// Apply is selected; otherwise both are zero.
	ApplyLockTimeout    time.Duration
	ApplyCleanupTimeout time.Duration
}

func (s *storeState) migrationDiagnostics() MigrationDiagnostics {
	// Only the sealed store owner defines the actual operation and Apply
	// budgets. ReferenceConfig.Migration's validation-only bounds are not
	// consumed by the migration operations.
	metadata := MigrationDiagnostics{
		StartupMode:      MigrationStartupNoAutomaticApply,
		OperationTimeout: s.config.PrimaryTimeout,
	}
	if policy := s.migrations; policy != nil {
		metadata.ExplicitApplySelected = true
		metadata.ApplyLockTimeout = policy.LockTimeout
		metadata.ApplyCleanupTimeout = policy.CleanupTimeout
	}
	return metadata
}
