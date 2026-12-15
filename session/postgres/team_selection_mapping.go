package postgres

import (
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const teamSelectionPrefix = "team.selection."

// TeamSelectionFields maps the complete original session and resolved select or
// clear intent into the organization-owned protected command. Until retains the
// original exclusive admission instant, UTC and microsecond exact, bounded by
// the source lifetime; no expiry is rounded or renewed. ExpectedVersion is the
// preference revision, not the session generation: zero means no existing row,
// and MaxUint64 is invalid because the native receipt must advance it.
// Returned fields are owned copies without raw bearer, cookie or synchronizer
// material. This pure mapping grants no custody, membership or execution rights.
func TeamSelectionFields(command session.TeamSelectionCommand, until time.Time, expectedVersion uint64) ([]identity.FeatureField, error) {
	c, err := command.Bindings()
	if err != nil || expectedVersion == ^uint64(0) {
		return nil, session.ErrInvalidSessionCommand
	}
	source, _ := c.Source.Bindings()
	lifetime, err := c.Source.Lifetime(source.LastActivityAt)
	if err != nil || !sessionReadTime(until) || until.Nanosecond()%1000 != 0 || !until.After(source.LastActivityAt) || until.After(lifetime.ExpiresAt) {
		return nil, session.ErrInvalidSessionCommand
	}
	fields, err := OriginalSessionFields(c.Source)
	// The public feature codec allows 128 fields. Reserve all four preference
	// members rather than dropping any original authentication or provenance.
	if err != nil || len(fields) > 124 {
		return nil, session.ErrInvalidSessionCommand
	}
	return append(fields,
		identity.FeatureField{Name: teamSelectionPrefix + "organization-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: c.Selection.OrganizationID}},
		identity.FeatureField{Name: teamSelectionPrefix + "team-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: c.Selection.TeamID}},
		identity.FeatureField{Name: teamSelectionPrefix + "valid-until", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: until.UTC()}},
		identity.FeatureField{Name: teamSelectionPrefix + "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: expectedVersion}},
	), nil
}

// TeamSelectionFromFields reconstructs structural intent only, retaining the
// exact original human, tenant, record, session generation and select/clear
// scope. The public feature codec rejects duplicate or inactive scalar values;
// the source and team.selection namespaces are closed. Other valid organization
// fields may coexist but remain that owner's schema and authority responsibility.
// Inputs must remain immutable during the call; the result owns its copies.
// No IO, current admission, canonical-ID authority or validity renewal occurs.
func TeamSelectionFromFields(binding identity.CommandBinding, fields []identity.FeatureField) (session.TeamSelectionCommand, time.Time, uint64, error) {
	deny := func() (session.TeamSelectionCommand, time.Time, uint64, error) {
		return session.TeamSelectionCommand{}, time.Time{}, 0, session.ErrInvalidSessionCommand
	}
	validated, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: session.TeamSelectionOperation(), Fields: fields})
	if err != nil {
		return deny()
	}
	projection, _ := validated.Feature()
	var sourceFields []identity.FeatureField
	selected := make(map[string]identity.FeatureValue, 4)
	for _, field := range projection.Fields {
		switch {
		case strings.HasPrefix(field.Name, originalSessionPrefix):
			sourceFields = append(sourceFields, field)
		case strings.HasPrefix(field.Name, teamSelectionPrefix):
			switch field.Name {
			case teamSelectionPrefix + "organization-id", teamSelectionPrefix + "team-id", teamSelectionPrefix + "valid-until", teamSelectionPrefix + "expected-version":
				selected[field.Name] = field.Value
			default:
				return deny()
			}
		}
	}
	if len(selected) != 4 {
		return deny()
	}
	organization, team := selected[teamSelectionPrefix+"organization-id"], selected[teamSelectionPrefix+"team-id"]
	deadline, version := selected[teamSelectionPrefix+"valid-until"], selected[teamSelectionPrefix+"expected-version"]
	if organization.Kind != identity.FeatureText || team.Kind != identity.FeatureText || deadline.Kind != identity.FeatureTime || version.Kind != identity.FeatureUint64 {
		return deny()
	}

	source, err := OriginalSessionFromFields(binding.TenantID, binding.UserID, sourceFields)
	if err != nil {
		return deny()
	}
	spec, _ := source.Bindings()
	selection := session.ActiveTeamSelection{
		TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version),
		OrganizationID: organization.Text, TeamID: team.Text,
	}
	command, err := session.NewTeamSelectionCommand(binding, source, selection)
	if err != nil {
		return deny()
	}
	if _, err := TeamSelectionFields(command, deadline.Time, version.Uint64); err != nil {
		return deny()
	}
	return command, deadline.Time, version.Uint64, nil
}
