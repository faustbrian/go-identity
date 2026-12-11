package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPasswordMaterialWorker borrows a Reference graph for
// opt-in trusted disposal of one current password verifier.
type UserAnonymizationPasswordMaterialWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordMaterial returns the explicitly selected direct-Go
// worker. Erase requires an initialized graph with the validated cutover.
func (f FeatureSet) UserAnonymizationPasswordMaterial() (*UserAnonymizationPasswordMaterialWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordMaterial == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordMaterialWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Erase disposes only the current password verifier for the exact admitted
// generation. A Staged result here means the transaction committed, including
// an exact retry. Held and Absent are read-only outcomes. Errors return no
// disposition. After uncertain commit, retry the same scope. The structural
// credential identity and version, prepared inputs, original receipts, and
// consumer acknowledgement remain untouched.
func (w *UserAnonymizationPasswordMaterialWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (passwordpg.UserAnonymizeMaterialResult, error) {
	var zero passwordpg.UserAnonymizeMaterialResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if s.passwordMaterial == nil {
		return zero, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	tx, err := w.service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	result, err := s.passwordMaterial.StageUserAnonymizeMaterialErasure(call, tx, scope, s.passwordSelection)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	switch result.Status {
	case passwordpg.UserAnonymizeMaterialAbsent, passwordpg.UserAnonymizeMaterialHeld:
		return result, nil
	case passwordpg.UserAnonymizeMaterialStaged:
		if err := tx.Commit(call); err != nil {
			return zero, identity.UnavailableError{}
		}
		return result, nil
	default:
		return zero, identity.UnavailableError{}
	}
}
