package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeSessionRotationWork borrows the admitted session consumer's
// transaction for original rotation-binding inspection only. It grants no
// recovery, mutation, credential or acknowledgement authority. Use it serially
// within the originating finite context and transaction. Zero is non-actionable.
type UserAnonymizeSessionRotationWork struct {
	state *userAnonymizeSessionCommandState
}

// Format does not expose the admitted scope or borrowed dependencies.
func (UserAnonymizeSessionRotationWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeSessionRotationWork(redacted)"))
}

// MarshalJSON does not serialize borrowed native custody.
func (UserAnonymizeSessionRotationWork) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LockUserAnonymizeSessionRotations checks the original committed pending
// trigger, frozen identity/session contract and live hold in the supplied
// transaction. It opens no transaction and reads no session storage.
func LockUserAnonymizeSessionRotations(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizeSessionRotationWork, error) {
	state, err := lockUserAnonymizeSessionCommand(ctx, tx, scope, selection, "user_anonymize_session_rotations")
	return UserAnonymizeSessionRotationWork{state: state}, err
}

// Held reports the locked hold. Zero is held and cannot read history.
func (w UserAnonymizeSessionRotationWork) Held() bool { return w.state == nil || w.state.held }

// CommittedRotation returns the original terminal binding only for the exact
// admitted subject, self-session refresh and successor versions. It uses the
// canonical journal and frozen native plan but does not recover participants.
// Pending returns identity.InProgressError; denials and other errors never
// return a binding. The earlier origin or call deadline always wins.
func (w UserAnonymizeSessionRotationWork) CommittedRotation(ctx context.Context, command identity.CommandID, sessionID string, before, after uint64) (identity.CommandBinding, error) {
	return w.state.committed(ctx, command, sessionID, before, after, sessionAnonymizationCommand{
		owner: "identity/session", operationID: "identity.session.refresh", schemaID: "session-refresh", eventType: "session.rotated.v1",
		field: "user_anonymize_session_rotation", contributor: sessionSnapshotContributor(),
	})
}
