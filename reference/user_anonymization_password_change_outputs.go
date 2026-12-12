package reference

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPasswordChangeOutputWorker borrows an initialized Reference
// graph for explicitly selected, trusted dispatch. It starts no jobs.
type UserAnonymizationPasswordChangeOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordChangeOutputSweepResult reports one committed page.
// Disposed includes originals already marked by the same cascade generation;
// Absent includes candidates without generated output. Neither count is a
// consumer acknowledgement or grounds to finalize an account.
type UserAnonymizationPasswordChangeOutputSweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
	Absent    int
}

// Format keeps pseudonymous cursors out of diagnostics.
func (UserAnonymizationPasswordChangeOutputSweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordChangeOutputSweepResult(redacted)")
}

// UserAnonymizationPasswordChangeOutputs returns the selected direct-Go worker.
// Retaining migration history alone does not select dispatch.
func (f FeatureSet) UserAnonymizationPasswordChangeOutputs() (*UserAnonymizationPasswordChangeOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordChangeOutputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordChangeOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases generated output for up to 16 original password-change commands
// in the current pending, unheld cascade. An empty after starts the first page;
// continue with NextAfter when More. Hold and errors never advance the page.
// On an uncertain commit, retry the same scope and original after. The initial
// prepared input, original receipt, replacement record and current credential
// are not changed.
func (w *UserAnonymizationPasswordChangeOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordChangeOutputSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordChangeOutputSweepResult{}, identity.UnavailableError{}
	}
	return w.service.sweepPasswordOrigins(ctx, scope, after, limit, passwordChangeOutputSweep)
}

type passwordSweepKind string

const (
	passwordChangeOutputSweep           passwordSweepKind = "password_change_output_sweep"
	passwordChangeInputSweep            passwordSweepKind = "password_change_input_sweep"
	passwordResetOutputSweep            passwordSweepKind = "password_reset_completion_output_sweep"
	passwordResetRequestOutputSweep     passwordSweepKind = "password_reset_request_output_sweep"
	phoneResetOutputSweep               passwordSweepKind = "phone_reset_completion_output_sweep"
	phoneResetRequestOutputSweep        passwordSweepKind = "phone_reset_request_output_sweep"
	phoneResetRequestInputSweep         passwordSweepKind = "phone_reset_request_input_sweep"
	passwordSigninRecordSweep           passwordSweepKind = "password_signin_record_sweep"
	passwordReauthenticationRecordSweep passwordSweepKind = "password_reauthentication_record_sweep"
	passwordMFAPrimarySweep             passwordSweepKind = "password_mfa_primary_sweep"
)

func (service UserAnonymizationService) sweepPasswordOrigins(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int, kind passwordSweepKind) (UserAnonymizationPasswordChangeOutputSweepResult, error) {
	var zero UserAnonymizationPasswordChangeOutputSweepResult
	if limit < 1 || limit > 16 {
		return zero, identity.InvalidInputError{Field: string(kind) + "_limit"}
	}
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, identity.InvalidInputError{Field: string(kind) + "_cursor"}
		}
	}
	call, done, s, err := service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	var origins *passwordpg.Repository
	switch kind {
	case passwordChangeOutputSweep:
		origins = s.passwordChangeOutputs
	case passwordChangeInputSweep:
		origins = s.passwordChangeInputs
	case passwordResetOutputSweep:
		origins = s.passwordResetOutputs
	case passwordResetRequestOutputSweep:
		origins = s.resetRequestOutputs
	case phoneResetOutputSweep:
		origins = s.phoneResetOutputs
	case phoneResetRequestOutputSweep:
		origins = s.phoneResetRequestOutputs
	case phoneResetRequestInputSweep:
		origins = s.phoneResetRequestInputs
	case passwordSigninRecordSweep:
		origins = s.passwordSigninRecords
	case passwordReauthenticationRecordSweep:
		origins = s.passwordReauthenticationRecords
	case passwordMFAPrimarySweep:
		if s.passwordMFAPrimaries != nil {
			origins = s.passwordMFAPrimaries.origins
		}
	}
	if origins == nil {
		return zero, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	tx, err := service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()

	selected := s.passwordSelection
	page, err := readPasswordSweepOrigins(call, tx, origins, scope, selected, after, limit, kind)
	if err != nil {
		return zero, err
	}
	if page.Held {
		return UserAnonymizationPasswordChangeOutputSweepResult{Held: true}, nil
	}
	if len(page.Commands) == 0 && (kind != phoneResetRequestOutputSweep || page.NextCursor == "") {
		return zero, call.Err()
	}
	result := UserAnonymizationPasswordChangeOutputSweepResult{NextAfter: page.NextCursor, More: page.HasMore}
	for _, command := range page.Commands {
		var outcome passwordChangeStage
		if kind == passwordMFAPrimarySweep {
			outcome, err = s.passwordMFAPrimaries.stage(call, tx, scope, selected, command)
		} else {
			outcome, err = stagePasswordSweep(call, tx, origins, scope, command, selected, kind)
		}
		if err != nil {
			return zero, err
		}
		switch outcome {
		case passwordChangeStageDisposed:
			result.Disposed++
		case passwordChangeStageAbsent:
			result.Absent++
		case passwordChangeStageHeld:
			return UserAnonymizationPasswordChangeOutputSweepResult{Held: true}, nil
		default:
			return zero, identity.UnavailableError{}
		}
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if err := tx.Commit(call); err != nil {
		// A failed acknowledgement may still have committed. Return no cursor;
		// the native marker makes the exact original page retry safe.
		return zero, identity.UnavailableError{}
	}
	return result, nil
}

func readPasswordSweepOrigins(ctx context.Context, tx pgx.Tx, origins *passwordpg.Repository, scope kernel.UserAnonymizeCascadeScope, selection passwordpg.UserAnonymizeMaterialSelection, after identity.CommandID, limit int, kind passwordSweepKind) (passwordpg.UserAnonymizePasswordChangeOrigins, error) {
	switch kind {
	case passwordResetOutputSweep:
		page, err := origins.ListUserAnonymizePasswordResetCompletionOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizePasswordResetCompletionOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins(page), err
	case passwordResetRequestOutputSweep:
		page, err := origins.ListUserAnonymizePasswordResetRequestOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizePasswordResetRequestOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins(page), err
	case phoneResetOutputSweep:
		page, err := origins.ListUserAnonymizePhoneResetCompletionOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizePhoneResetCompletionOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins(page), err
	case phoneResetRequestOutputSweep:
		page, err := origins.ListUserAnonymizePhoneResetRequestOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizePhoneResetRequestOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins{
			Commands: page.Commands, NextCursor: page.NextCursor, HasMore: !page.Drained, Held: page.Held,
		}, err
	case phoneResetRequestInputSweep:
		page, err := origins.ListUserAnonymizePhoneResetRequestInputOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizePhoneResetRequestOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins{
			Commands: page.Commands, NextCursor: page.NextCursor, HasMore: !page.Drained, Held: page.Held,
		}, err
	case passwordSigninRecordSweep:
		page, err := origins.ListUserAnonymizeSigninRecordOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizeSigninRecordOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins(page), err
	case passwordReauthenticationRecordSweep:
		page, err := origins.ListUserAnonymizeReauthenticationRecordOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizeReauthenticationRecordOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins(page), err
	case passwordMFAPrimarySweep:
		page, err := origins.ListUserAnonymizeMFAPrimaryOrigins(ctx, tx, scope, selection,
			passwordpg.UserAnonymizeMFAPrimaryOriginPage{After: after, Limit: limit})
		return passwordpg.UserAnonymizePasswordChangeOrigins(page), err
	}
	return origins.ListUserAnonymizePasswordChangeOrigins(ctx, tx, scope, selection,
		passwordpg.UserAnonymizePasswordChangeOriginPage{After: after, Limit: limit})
}

type passwordChangeStage uint8

const (
	passwordChangeStageDisposed passwordChangeStage = iota + 1
	passwordChangeStageAbsent
	passwordChangeStageHeld
)

func stagePasswordSweep(ctx context.Context, tx pgx.Tx, origins *passwordpg.Repository, scope kernel.UserAnonymizeCascadeScope, command identity.CommandID, selected passwordpg.UserAnonymizeMaterialSelection, kind passwordSweepKind) (passwordChangeStage, error) {
	switch kind {
	case passwordReauthenticationRecordSweep:
		result, err := origins.StageUserAnonymizeReauthenticationRecordErasure(ctx, tx, scope, selected, command)
		if err != nil {
			return 0, err
		}
		switch result {
		case passwordpg.UserAnonymizeReauthenticationRecordStaged:
			return passwordChangeStageDisposed, nil
		case passwordpg.UserAnonymizeReauthenticationRecordHeld:
			return passwordChangeStageHeld, nil
		}
	case passwordSigninRecordSweep:
		result, err := origins.StageUserAnonymizeSigninRecordErasure(ctx, tx, scope, selected, command)
		if err != nil {
			return 0, err
		}
		switch result {
		case passwordpg.UserAnonymizeSigninRecordStaged:
			return passwordChangeStageDisposed, nil
		case passwordpg.UserAnonymizeSigninRecordHeld:
			return passwordChangeStageHeld, nil
		}
	case passwordChangeInputSweep:
		result, err := kernel.StageUserAnonymizePasswordChangeInputErasure(ctx, tx, scope, command, kernel.UserAnonymizePasswordChangeInputSelection(selected))
		if err != nil {
			return 0, err
		}
		switch result.Status {
		case kernel.UserAnonymizePasswordChangeInputStaged:
			return passwordChangeStageDisposed, nil
		case kernel.UserAnonymizePasswordChangeInputAbsent:
			return passwordChangeStageAbsent, nil
		case kernel.UserAnonymizePasswordChangeInputHeld:
			return passwordChangeStageHeld, nil
		}
	case passwordChangeOutputSweep:
		result, err := kernel.StageUserAnonymizePasswordChangeOutputErasure(ctx, tx, scope, command, kernel.UserAnonymizePasswordChangeOutputSelection(selected))
		if err != nil {
			return 0, err
		}
		switch result.Status {
		case kernel.UserAnonymizePasswordChangeOutputStaged:
			return passwordChangeStageDisposed, nil
		case kernel.UserAnonymizePasswordChangeOutputAbsent:
			return passwordChangeStageAbsent, nil
		case kernel.UserAnonymizePasswordChangeOutputHeld:
			return passwordChangeStageHeld, nil
		}
	case passwordResetOutputSweep, phoneResetOutputSweep:
		stage := kernel.StageUserAnonymizePasswordResetCompletionOutputErasure
		if kind == phoneResetOutputSweep {
			stage = kernel.StageUserAnonymizePhoneResetCompletionOutputErasure
		}
		result, err := stage(ctx, tx, scope, command, kernel.UserAnonymizePasswordResetCompletionOutputSelection(selected))
		if err != nil {
			return 0, err
		}
		switch result.Status {
		case kernel.UserAnonymizePasswordResetCompletionOutputStaged:
			return passwordChangeStageDisposed, nil
		case kernel.UserAnonymizePasswordResetCompletionOutputAbsent:
			return passwordChangeStageAbsent, nil
		case kernel.UserAnonymizePasswordResetCompletionOutputHeld:
			return passwordChangeStageHeld, nil
		}
	case passwordResetRequestOutputSweep:
		result, err := kernel.StageUserAnonymizePasswordResetRequestOutputErasure(ctx, tx, scope, command, kernel.UserAnonymizePasswordResetRequestOutputSelection(selected))
		if err != nil {
			return 0, err
		}
		switch result.Status {
		case kernel.UserAnonymizePasswordResetRequestOutputStaged:
			return passwordChangeStageDisposed, nil
		case kernel.UserAnonymizePasswordResetRequestOutputAbsent:
			return passwordChangeStageAbsent, nil
		case kernel.UserAnonymizePasswordResetRequestOutputHeld:
			return passwordChangeStageHeld, nil
		}
	case phoneResetRequestOutputSweep:
		result, err := kernel.StageUserAnonymizePhoneResetRequestOutputErasure(ctx, tx, scope, command, kernel.UserAnonymizePhoneResetRequestOutputSelection(selected))
		if err != nil {
			return 0, err
		}
		switch result.Status {
		case kernel.UserAnonymizePhoneResetRequestOutputStaged:
			return passwordChangeStageDisposed, nil
		case kernel.UserAnonymizePhoneResetRequestOutputAbsent:
			return passwordChangeStageAbsent, nil
		case kernel.UserAnonymizePhoneResetRequestOutputHeld:
			return passwordChangeStageHeld, nil
		}
	case phoneResetRequestInputSweep:
		result, err := kernel.StageUserAnonymizePhoneResetRequestInputErasure(ctx, tx, scope, kernel.UserAnonymizePhoneResetRequestInputSelection(selected), command)
		if err != nil {
			return 0, err
		}
		switch result.Status {
		case kernel.UserAnonymizePhoneResetRequestInputStaged:
			return passwordChangeStageDisposed, nil
		case kernel.UserAnonymizePhoneResetRequestInputAbsent:
			return passwordChangeStageAbsent, nil
		case kernel.UserAnonymizePhoneResetRequestInputHeld:
			return passwordChangeStageHeld, nil
		}
	}
	return 0, identity.UnavailableError{}
}
