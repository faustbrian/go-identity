package postgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeOrganizationSelectionWork borrows the admitted session
// consumer's transaction to verify the organization-owned original selection
// binding. It grants no mutation, recovery, disclosure or acknowledgement
// authority. Use it serially within the originating finite context and
// transaction. Zero is non-actionable.
type UserAnonymizeOrganizationSelectionWork struct {
	state *userAnonymizeSessionCommandState
}

// Format does not expose the admitted scope or borrowed dependencies.
func (UserAnonymizeOrganizationSelectionWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeOrganizationSelectionWork(redacted)"))
}

// MarshalJSON does not serialize borrowed native custody.
func (UserAnonymizeOrganizationSelectionWork) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LockUserAnonymizeOrganizationSelections checks the original committed pending
// trigger, frozen identity/session contract and live hold in the supplied
// transaction. It opens no transaction and reads no organization or session
// storage.
func LockUserAnonymizeOrganizationSelections(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, selection UserAnonymizeConsumerSelection) (UserAnonymizeOrganizationSelectionWork, error) {
	state, err := lockUserAnonymizeSessionCommand(ctx, tx, scope, selection, "user_anonymize_organization_selections")
	return UserAnonymizeOrganizationSelectionWork{state: state}, err
}

// Held reports the locked hold. Zero is held and cannot read history.
func (w UserAnonymizeOrganizationSelectionWork) Held() bool { return w.state == nil || w.state.held }

// CommittedSelection returns the exact original terminal binding of the
// admitted subject's self-session selection and successor version. It requires
// the organization membership contributor's frozen native plan. Pending
// returns identity.InProgressError. Errors never return a binding, and the
// earliest context deadline always wins.
func (w UserAnonymizeOrganizationSelectionWork) CommittedSelection(ctx context.Context, command identity.CommandID, sessionID string, before, after uint64) (identity.CommandBinding, error) {
	return w.state.committed(ctx, command, sessionID, before, after, sessionAnonymizationCommand{
		owner: "organization", operationID: "identity.organization.active-set", schemaID: "organization-active-selection", eventType: "session.organization_changed.v1",
		field: "user_anonymize_organization_selection", contributor: ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1},
	})
}
