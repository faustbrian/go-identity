package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

type passwordMFAPrimarySweepState struct {
	origins *passwordpg.Repository
	owners  map[string]*passwordpg.SigninService
}

func (s *passwordMFAPrimarySweepState) bindOwners(c StoreConfiguration, primary *passwordpg.SigninService, username *usernameState, phone *phoneSigninState) error {
	if s == nil {
		return nil
	}
	if primary == nil || c.PasswordSignin == nil || c.PasswordSignin.MFA == nil {
		return identity.InvalidInputError{Field: "reference_user_anonymization_password_mfa_primary"}
	}
	operation := "identity.password.signin"
	if c.PasswordSignin.Native.Phone != nil {
		operation = "identity.phone.password-signin"
	}
	s.owners = map[string]*passwordpg.SigninService{operation: primary}
	if c.Username != nil && c.Username.TOTP != nil && username != nil && username.signin != nil {
		s.owners["identity.username.signin"] = username.signin
	}
	if c.PhoneSignin != nil && c.PhoneSignin.TOTP != nil && phone != nil && phone.owner != nil {
		s.owners["identity.phone.password-signin"] = phone.owner
	}
	return nil
}

func (s *passwordMFAPrimarySweepState) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selected passwordpg.UserAnonymizeMaterialSelection, command identity.CommandID) (passwordChangeStage, error) {
	// Discovery lends IDs only. Use kernel-owned committed provenance to
	// choose the matching MFA profile; never try different sign-in services.
	origin, err := kernel.ReadUserAnonymizePasswordMFAOrigin(ctx, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: selected.Contract, RetentionPolicyVersion: selected.RetentionPolicyVersion,
	}, command)
	if err != nil {
		return 0, err
	}
	if origin.Held {
		return passwordChangeStageHeld, nil
	}
	owner := s.owners[origin.Binding.OperationID]
	if owner == nil {
		// An older deployment may have written this profile. Missing its
		// verifier is not proof of disposal, absence or page completion.
		return 0, identity.UnavailableError{}
	}
	result, err := owner.StageUserAnonymizeMFAPrimaryRecordErasure(ctx, tx, scope, selected, command)
	if err != nil {
		return 0, err
	}
	switch result {
	case passwordpg.UserAnonymizeMFAPrimaryRecordStaged:
		return passwordChangeStageDisposed, nil
	case passwordpg.UserAnonymizeMFAPrimaryRecordHeld:
		return passwordChangeStageHeld, nil
	default:
		return 0, identity.UnavailableError{}
	}
}

// UserAnonymizationPasswordMFAPrimaryWorker handles explicit, trusted cleanup
// of retained non-final password MFA primaries. It owns no routes or jobs.
type UserAnonymizationPasswordMFAPrimaryWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordMFAPrimarySweepResult describes a committed page
// of payload-only dispositions. It does not acknowledge the password consumer
// or complete the account's anonymization.
type UserAnonymizationPasswordMFAPrimarySweepResult struct {
	NextAfter identity.CommandID
	More      bool
	Held      bool
	Disposed  int
}

// Format withholds the original command cursor from diagnostics.
func (UserAnonymizationPasswordMFAPrimarySweepResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.UserAnonymizationPasswordMFAPrimarySweepResult(redacted)")
}

// UserAnonymizationPasswordMFAPrimaries exposes only an explicitly selected
// native worker. Schema preparation or retention does not select it.
func (f FeatureSet) UserAnonymizationPasswordMFAPrimaries() (*UserAnonymizationPasswordMFAPrimaryWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordMFAPrimaries == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordMFAPrimaryWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases up to 16 selected retained primaries in one transaction. A hold,
// unavailable profile or uncertain commit never returns a cursor. After an
// uncertain commit, retry from the same after; already disposed payloads are
// excluded from discovery. Native challenge history, continuation and session
// effects are not changed.
func (w *UserAnonymizationPasswordMFAPrimaryWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordMFAPrimarySweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordMFAPrimarySweepResult{}, identity.UnavailableError{}
	}
	out, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, passwordMFAPrimarySweep)
	return UserAnonymizationPasswordMFAPrimarySweepResult{NextAfter: out.NextAfter, More: out.More, Held: out.Held, Disposed: out.Disposed}, err
}
