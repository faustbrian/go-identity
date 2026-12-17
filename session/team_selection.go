package session

import (
	"fmt"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// ActiveTeamSelection identifies a non-authorizing preference on the exact
// session generation. An empty OrganizationID and TeamID explicitly clear it.
// For a selection, the organization owner resolves the team in the human's
// current membership; it must not take OrganizationID from the HTTP request.
type ActiveTeamSelection struct {
	TenantID       identity.TenantID
	SessionID      string
	SessionVersion SessionVersion
	OrganizationID string
	TeamID         string
}

// TeamSelectionCommandSpec binds the organization command to the original
// session and requested preference. It contains no successor authentication
// state: persisting this preference must not rotate or renew the session.
type TeamSelectionCommandSpec struct {
	Binding   identity.CommandBinding
	Source    Session
	Selection ActiveTeamSelection
}

// TeamSelectionCommand freezes the original structural intent. Zero is invalid
// and copies are concurrency safe. Possession proves neither session admission
// nor team membership.
type TeamSelectionCommand struct {
	state *TeamSelectionCommandSpec
}

// TeamSelectionOperation is the organization-owned feature operation. The
// session owner participates in its transaction without creating a second
// command or dispatch authority.
func TeamSelectionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{
		Owner: "organization", OperationID: "identity.organization.team.active-set",
		SchemaID: "organization-active-team-selection", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired,
	}
}

// NewTeamSelectionCommand binds select or clear to the exact human's original
// session without IO. The organization owner remains responsible for canonical
// IDs and current team and membership checks. The native transaction must also
// preserve the original admission deadline and enforce the exact session
// generation before persisting or returning current selection.
func NewTeamSelectionCommand(binding identity.CommandBinding, source Session, selection ActiveTeamSelection) (TeamSelectionCommand, error) {
	record, err := source.Bindings()
	if err != nil || record.Authentication.Kind == AuthenticationAnonymous || binding.ValidateFor(TeamSelectionOperation()) != nil {
		return TeamSelectionCommand{}, ErrInvalidSessionCommand
	}
	selfCommand := binding.TenantID == record.TenantID && binding.UserID == record.UserID && binding.RecordID == record.SessionID &&
		binding.ActorKind == authorization.SubjectUser && string(binding.ActorID) == string(record.UserID)
	exactSession := selection.TenantID == record.TenantID && selection.SessionID == record.SessionID &&
		uint64(selection.SessionVersion) == record.Version
	if !selfCommand || !exactSession {
		return TeamSelectionCommand{}, ErrInvalidSessionCommand
	}

	clear := selection.OrganizationID == "" && selection.TeamID == ""
	if !clear {
		if !authorityKey(selection.OrganizationID, 128) || !authorityKey(selection.TeamID, 128) {
			return TeamSelectionCommand{}, ErrInvalidSessionCommand
		}
		vector, err := record.Authority.Bindings()
		if err != nil || (vector.Organization.Present && vector.ActiveOrganizationID != selection.OrganizationID) {
			return TeamSelectionCommand{}, ErrInvalidSessionCommand
		}
	}

	selection.SessionID = strings.Clone(selection.SessionID)
	selection.TenantID = identity.TenantID(strings.Clone(string(selection.TenantID)))
	selection.OrganizationID = strings.Clone(selection.OrganizationID)
	selection.TeamID = strings.Clone(selection.TeamID)
	return TeamSelectionCommand{state: &TeamSelectionCommandSpec{
		Binding: cloneCommandBinding(binding), Source: source, Selection: selection,
	}}, nil
}

// Bindings returns a copy of the immutable structural intent for the native
// executor. It is not a live authentication or authorization observation.
func (c TeamSelectionCommand) Bindings() (TeamSelectionCommandSpec, error) {
	if c.state == nil {
		return TeamSelectionCommandSpec{}, ErrInvalidSessionCommand
	}
	return *c.state, nil
}

// ValidateAt checks only the original session's idle and absolute lifetime.
// It does not extend activity, reissue an admission lease or check membership.
func (c TeamSelectionCommand) ValidateAt(now time.Time) error {
	if c.state == nil {
		return ErrInvalidSessionCommand
	}
	_, err := c.state.Source.lifetimeAcrossClocks(now)
	return err
}

// Format omits correlated session and command data.
func (TeamSelectionCommand) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.TeamSelectionCommand(redacted)"))
}

// MarshalJSON refuses to serialize the original session and command implicitly.
func (TeamSelectionCommand) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText refuses implicit text and map-key serialization.
func (TeamSelectionCommand) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
