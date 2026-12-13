package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// MFAOTPInputCleanupConfiguration selects bounded disposal of committed
// password-origin MFA OTP completion input under an admitted cascade.
type MFAOTPInputCleanupConfiguration struct {
	// Enable permits trusted Go dispatch after initialization. False retains
	// and checks the selected storage without exposing a worker.
	Enable bool
	// UseInstalledHistory checks previously installed kernel and issuance-index
	// storage instead of adding those histories to Reference's migration plan.
	// Keep the migration selection unchanged after installation.
	UseInstalledHistory bool
}

// ComposeStoresWithMFAOTPInputCleanup selects the native password OTP and
// anonymization owners' committed input cleanup. It does not mount HTTP,
// install migrations, connect to a cache or start a scheduler.
func ComposeStoresWithMFAOTPInputCleanup(c StoreConfiguration, d ReferenceDependencies, selected MFAOTPInputCleanupConfiguration) (StoreSet, error) {
	if c.UserAnonymization == nil || c.PasswordSignin == nil || c.PasswordSignin.OTP == nil || c.Session == nil ||
		c.Session.Native.Execution.Repository.Schema != c.PasswordSignin.Native.Session.Schema {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_user_anonymization_mfa_otp_input"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{mfaOTPInputCleanup: &selected})
}

type mfaOTPInputCleanupState struct {
	config     MFAOTPInputCleanupConfiguration
	repository *sessionpg.Repository
	schema     string
	selection  kernel.UserAnonymizeMFAOTPInputSelection
}

func newMFAOTPInputCleanupState(c StoreConfiguration, d ReferenceDependencies, selected MFAOTPInputCleanupConfiguration) (*mfaOTPInputCleanupState, error) {
	repositoryConfig := c.Session.Native.Execution.Repository
	repository, err := sessionpg.NewRepository(d.PostgreSQL, repositoryConfig)
	if err != nil {
		return nil, err
	}
	return &mfaOTPInputCleanupState{
		config: selected, repository: repository, schema: repositoryConfig.Schema,
		selection: kernel.UserAnonymizeMFAOTPInputSelection{
			Contract:               c.UserAnonymization.ConsumerContracts["identity/mfa"],
			RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion,
		},
	}, nil
}

func (s *mfaOTPInputCleanupState) indexSource() migrations.Source {
	return sessionpg.UserAnonymizeCacheTargetMigrationSource{Schema: s.schema, Version: 1}
}

// UserAnonymizationMFAOTPInputIndexMigrationSource selects the shared native
// issuance index for the managed OTP input history. Apply it in the existing
// UserAnonymizationSessionCacheMigrationNamespace after Reference's plan.
func (s StoreSet) UserAnonymizationMFAOTPInputIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil {
		return nil, identity.UnavailableError{}
	}
	n := f.userAnonymization.mfaOTPInputCleanup
	if n == nil || n.config.UseInstalledHistory {
		return nil, identity.UnavailableError{}
	}
	return n.indexSource(), nil
}

// UserAnonymizationMFAOTPInputWorker borrows the initialized primary graph.
type UserAnonymizationMFAOTPInputWorker struct{ service UserAnonymizationService }

// UserAnonymizationMFAOTPInputs exposes only explicitly selected dispatch.
func (f FeatureSet) UserAnonymizationMFAOTPInputs() (*UserAnonymizationMFAOTPInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || !graph.userAnonymization.mfaOTPInputCleanupEnabled() {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationMFAOTPInputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep commits one bounded page of retained native session receipts. It needs
// no original command ID. Begin with an empty cursor and retain the next
// cursor only on success. A hold or error returns no progress; retry from the
// last confirmed cursor after an uncertain commit. This does not acknowledge
// MFA, remove other factors or complete the cascade.
func (w *UserAnonymizationMFAOTPInputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page sessionpg.UserAnonymizeMFAOTPInputPage) (sessionpg.UserAnonymizeMFAOTPInputPageResult, error) {
	if w == nil {
		return sessionpg.UserAnonymizeMFAOTPInputPageResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		(*userAnonymizationState).mfaOTPInputCleanupEnabled,
		func(ctx context.Context, tx pgx.Tx, state *userAnonymizationState) (sessionpg.UserAnonymizeMFAOTPInputPageResult, error) {
			n := state.mfaOTPInputCleanup
			return n.repository.EraseUserAnonymizeMFAOTPInputPage(ctx, tx, scope, n.selection, page)
		})
}

func (s *userAnonymizationState) mfaOTPInputCleanupEnabled() bool {
	return s != nil && s.mfaOTPInputCleanup != nil && s.mfaOTPInputCleanup.config.Enable
}

func (s StoreSet) requireMFAOTPInputCleanupStorage(ctx context.Context, selected *mfaOTPInputCleanupState) error {
	if selected == nil {
		return nil
	}
	if err := selected.repository.CheckUserAnonymizeMFAOTPInputStorage(ctx); err != nil {
		return err
	}
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, mfaOTPInputCleanupStorageSQL).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

const mfaOTPInputCleanupStorageSQL = `WITH command AS (
 SELECT pg_catalog.to_regclass('identity.commands') AS relation
), guards(name,handler,kind) AS (VALUES
 ('identity_mfa_otp_input_disposition_insert','identity.guard_mfa_otp_input_disposition()',7),
 ('identity_mfa_otp_input_disposition_update','identity.guard_mfa_otp_input_disposition()',19),
 ('identity_mfa_otp_input_disposition_delete','identity.guard_mfa_otp_input_disposition()',11),
 ('identity_mfa_otp_input_disposition_no_truncate','identity.guard_mfa_otp_input_disposition()',34),
 ('identity_preparation_declaration_immutable','identity.guard_preparation_declaration()',19))
 SELECT NOT EXISTS (SELECT 1 FROM guards g WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=c.relation AND t.tgname=g.name AND t.tgfoid=pg_catalog.to_regprocedure(g.handler)
   AND t.tgtype=g.kind AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint s WHERE s.conrelid=c.relation
  AND s.conname='identity_mfa_otp_input_disposition_shape' AND s.contype='c' AND s.convalidated)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid=c.relation
  AND t.tgname='identity_preparation_declaration_immutable' AND t.tgqual IS NOT NULL
  AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'mfa_otp_input_erased_cascade_id')>0
  AND strpos(pg_catalog.pg_get_triggerdef(t.oid),'identity.mfa.otp-verify')>0)
 AND NOT EXISTS (SELECT 1 FROM (VALUES
  ('mfa_otp_input_erased_cascade_id'),('mfa_otp_input_erased_generation')) AS columns(name)
  WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.relation
   AND a.attname=columns.name AND a.attnum>0 AND NOT a.attisdropped))
 FROM command c`
