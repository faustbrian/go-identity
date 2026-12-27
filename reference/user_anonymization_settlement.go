package reference

import (
	"context"
	"errors"
	"fmt"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// UserAnonymizationSettlementNamespace is the ledger namespace of the
// settlement migration and the pending-cascade index the sweep pages through.
const UserAnonymizationSettlementNamespace = "identity_user_anonymization_settlement"

// UserAnonymizationAbsenceNamespace is the ledger namespace of the
// never-composed absence history settlement writes through.
const UserAnonymizationAbsenceNamespace = "identity_user_anonymization_absence"

// UserAnonymizationSettlementIndexNamespace holds the concurrent pending
// cascade index; apply UserAnonymizationSettlementIndexMigrationSource with
// the native PostgreSQL runner after the transactional Reference plan.
const UserAnonymizationSettlementIndexNamespace = "identity_user_anonymization_settlement_index"

// UserAnonymizationSettlementIndexMigrationSource returns the native-only
// pending cascade index history of a graph that composes user anonymization.
func (s StoreSet) UserAnonymizationSettlementIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || s.state.features == nil || s.state.features.userAnonymization == nil || s.state.features.userAnonymization.settlement == nil {
		return nil, identity.UnavailableError{}
	}
	return kernel.UserAnonymizePendingIndexMigrationSource{Version: 1}, nil
}

// composeUserAnonymizationSettlement builds the settlement service composed
// with every user anonymization, once the graph's consumer composition is
// known, so never-composed consumers close through absence. It borrows the
// anonymization coordinator's policies and its own recoverable audit and
// lifecycle owners; the caller fixes only the service-account subject, the
// settle action and the policy revision, and each settle is decided for its
// own tenant and user.
func composeUserAnonymizationSettlement(c StoreConfiguration, d ReferenceDependencies, absence kernel.UserAnonymizeConsumerAbsence) (*kernel.UserAnonymizeSettlementService, error) {
	n := c.UserAnonymization
	config := c.PasswordVerification.Native.Coordinator
	if n == nil || n.SettlementSubject == "" || config.AdmissionPolicy == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_settlement"}
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	revision := config.AdmissionPolicy.PolicyVersion
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(revision), Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: n.SettlementSubject},
		Action:  authorization.Action(identity.UserAnonymizeSettleOperation().OperationID), Resource: authorization.Resource{Type: "identity.user"},
	}}
	service, err := kernel.NewUserAnonymizeSettlementService(kernel.UserAnonymizeSettlementServiceConfig{
		Pool: d.PostgreSQL, Audit: audit, Lifecycle: lifecycle, Coordinator: config, Caller: caller, Absence: absence,
		PolicyID: n.PolicyID, PolicyVersion: revision, RetentionPolicyVersion: n.RetentionPolicyVersion,
	})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_settlement"}
	}
	return service, nil
}

// userAnonymizationSettlementMigrationCatalog appends the settlement history
// after the owner chain: the transactional expansion and validation, then
// the concurrent pending-cascade index, installed by the native runner.
func (s StoreSet) userAnonymizationSettlementMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.settlement == nil {
		return catalog, nil
	}
	absence, err := (kernel.UserAnonymizeConsumerAbsenceMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	settlement, err := (kernel.UserAnonymizeSettlementMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	index, err := (kernel.UserAnonymizePendingIndexMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog,
		// Settlement records never-composed consumers as absence rows, so the
		// absence history precedes it.
		migrationHistory{namespace: UserAnonymizationAbsenceNamespace, history: absence,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity", columns: []string{"user_anonymize_consumer_applications.absence_reason"}}}},
		migrationHistory{namespace: UserAnonymizationSettlementNamespace, history: settlement,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
			guards: []migrationGuard{{version: 1, schema: "identity", constraints: []string{
				"user_anonymize_cascades.user_anonymize_cascades_terminal_state", "user_anonymize_cascades.user_anonymize_cascades_settlement"}}}},
		migrationHistory{namespace: UserAnonymizationSettlementIndexNamespace, history: index,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres"}, nativeOnly: true, nativeAfterReference: true,
			guards: []migrationGuard{{version: 1, schema: "identity", tables: []string{"user_anonymize_cascades_pending"}}}}), nil
}

// requireUserAnonymizationSettlementStorage verifies, at startup and in
// readiness, that both settlement constraints and the absence constraint
// exist and are validated and the pending cascade index is valid.
func (s StoreSet) requireUserAnonymizationSettlementStorage(ctx context.Context) error {
	n := s.state.features.userAnonymization
	if n == nil || n.settlement == nil {
		return nil
	}
	var validated int
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint
 WHERE convalidated AND (conrelid=to_regclass('identity.user_anonymize_cascades')
 AND conname IN ('user_anonymize_cascades_terminal_state','user_anonymize_cascades_settlement')
 OR conrelid=to_regclass('identity.user_anonymize_consumer_applications') AND conname='user_anonymize_consumer_applications_absence')`).Scan(&validated); err != nil {
		return checkFailure(ctx, err)
	}
	if validated != 3 {
		return userAnonymizationSettlementStorageMismatch{}
	}
	var indexed bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid=to_regclass('identity.user_anonymize_cascades_pending') AND i.indisvalid)`).Scan(&indexed); err != nil {
		return checkFailure(ctx, err)
	}
	if !indexed {
		return userAnonymizationSettlementStorageMismatch{}
	}
	return nil
}

// userAnonymizationSettlementStorageMismatch is a missing or unvalidated
// settlement constraint or index, as distinct from a failed read; it
// unwraps to identity.UnavailableError.
type userAnonymizationSettlementStorageMismatch struct{}

func (userAnonymizationSettlementStorageMismatch) Error() string {
	return "reference: user anonymization settlement storage is missing or unvalidated"
}

func (userAnonymizationSettlementStorageMismatch) Unwrap() error { return identity.UnavailableError{} }

// UserAnonymizationSettlementSweep is one bounded settlement pass. Settled
// cascades reached their terminal state in this pass; Pending ones still have
// open consumers or export objects and are retried on a later pass. Failed
// carries scopes whose settle failed for another reason; retry them later.
// Cascades of tenants this graph does not serve are skipped.
// Next resumes the pass; More reports whether the page was full.
type UserAnonymizationSettlementSweep struct {
	Settled []kernel.UserAnonymizeCascadeScope
	Pending []UserAnonymizationPendingSettlement
	Failed  []UserAnonymizationFailedSettlement
	Next    kernel.UserAnonymizePendingCursor
	More    bool
}

// UserAnonymizationFailedSettlement names a cascade whose settle failed this
// pass and the typed reason; retry it on a later pass.
type UserAnonymizationFailedSettlement struct {
	Scope kernel.UserAnonymizeCascadeScope
	Err   error
}

// UserAnonymizationPendingSettlement names a cascade that cannot settle yet
// and what still blocks it.
type UserAnonymizationPendingSettlement struct {
	Scope   kernel.UserAnonymizeCascadeScope
	Blocked kernel.UserAnonymizeOpenClosure
}

// UserAnonymizationSettlementWorker settles pending user anonymizations of
// this graph. It owns no background loop: the deployment calls Sweep on a
// bounded schedule, resuming from each result's Next until More is false,
// then starting again from the zero cursor.
type UserAnonymizationSettlementWorker struct {
	service UserAnonymizationService
	native  *kernel.UserAnonymizeSettlementService
}

func (*UserAnonymizationSettlementWorker) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.UserAnonymizationSettlementWorker(redacted)"))
}

// UserAnonymizationSettlement returns the settlement worker composed with
// user anonymization.
func (f FeatureSet) UserAnonymizationSettlement() (*UserAnonymizationSettlementWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.userAnonymization == nil || f.state.features.userAnonymization.settlement == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSettlementWorker{service: UserAnonymizationService(f), native: f.state.features.userAnonymization.settlement}, nil
}

// Sweep reads up to limit (1..64) pending cascades after cursor, observes
// each and settles the ones whose closure is complete. A closure open when
// observed, or reopened before the settle commits, is reported pending. An
// unknown settle outcome is recovered once with the same command.
func (w *UserAnonymizationSettlementWorker) Sweep(ctx context.Context, cursor kernel.UserAnonymizePendingCursor, limit int) (UserAnonymizationSettlementSweep, error) {
	var out UserAnonymizationSettlementSweep
	if w == nil || w.native == nil {
		return out, identity.UnavailableError{}
	}
	call, done, err := w.service.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	page, err := kernel.SelectPendingUserAnonymizeCascades(call, w.service.state.pool.Raw(), cursor, limit)
	if err != nil {
		return out, err
	}
	out.Next, out.More = page.Next, page.More
	for _, scope := range page.Scopes {
		// A cascade of a tenant this graph does not serve belongs to another
		// deployment's sweep; it is skipped, not reported.
		if w.service.state.tenants[string(scope.TenantID)] == nil {
			continue
		}
		open, version, err := w.native.Observe(call, scope)
		if err != nil {
			out.Failed = append(out.Failed, UserAnonymizationFailedSettlement{Scope: scope, Err: err})
			continue
		}
		if open.Consumers != 0 || open.Objects != 0 {
			out.Pending = append(out.Pending, UserAnonymizationPendingSettlement{Scope: scope, Blocked: open})
			continue
		}
		id, err := identity.NewCommandID()
		if err != nil {
			return out, identity.UnavailableError{}
		}
		result, err := w.native.Settle(call, id, kernel.UserAnonymizeSettlementScope{Cascade: scope, UserVersion: version})
		if errors.As(err, new(identity.UnknownCommitError)) {
			result, err = w.native.Recover(call, id, scope)
		}
		var conflict identity.ConflictError
		switch {
		case errors.Is(err, kernel.ErrUserAnonymizeSettlementPending), errors.As(err, &conflict):
			out.Pending = append(out.Pending, UserAnonymizationPendingSettlement{Scope: scope})
		case err != nil:
			out.Failed = append(out.Failed, UserAnonymizationFailedSettlement{Scope: scope, Err: err})
		case result.Outcome != identity.CommitOutcomeCommitted:
			out.Failed = append(out.Failed, UserAnonymizationFailedSettlement{Scope: scope, Err: identity.UnavailableError{}})
		default:
			out.Settled = append(out.Settled, scope)
		}
	}
	return out, nil
}
