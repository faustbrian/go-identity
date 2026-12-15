package postgres

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

const teamSelectionEvent = "session.team_selection_changed.v1"

// TeamSelectionEffect owns the session preference CAS inside the registered
// organization participant's Work. It can only write the preference; it
// does not update a session, grant authority, or authenticate credentials.
// The participant must fence current organization and team membership,
// original authentication and CSRF before Apply and through final Check.
type TeamSelectionEffect struct {
	config Config
	table  string
}

// NewTeamSelectionEffect freezes the session schema without IO. Install
// TeamSelectionMigrationSource before enabling the organization participant.
// The effect borrows the caller's Work and owns no resources or goroutines.
func NewTeamSelectionEffect(c Config) (*TeamSelectionEffect, error) {
	if !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return nil, session.ErrInvalidSessionCommand
	}
	c.Schema = strings.Clone(c.Schema)
	return &TeamSelectionEffect{config: c, table: pgx.Identifier{c.Schema, "team_selections"}.Sanitize()}, nil
}

type teamSelectionMutation struct {
	original      session.Session
	selection     session.ActiveTeamSelection
	until         time.Time
	before, after uint64
}

func teamSelectionIntent(w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) (teamSelectionMutation, error) {
	binding, registration, life, err := w.FeatureScope(owner)
	feature, ok := command.Feature()
	if err != nil || !ok || feature.Binding != binding || registration.Operation != session.TeamSelectionOperation() ||
		registration.Contributor != organizationSelectionOwner() || life.EventType != teamSelectionEvent {
		return teamSelectionMutation{}, session.ErrInvalidSessionCommand
	}
	mapped, until, before, err := TeamSelectionFromFields(binding, feature.Fields)
	if err != nil || before == math.MaxUint64 || life.BeforeVersion != before || life.AfterVersion != before+1 {
		return teamSelectionMutation{}, session.ErrInvalidSessionCommand
	}
	intent, err := mapped.Bindings()
	if err != nil {
		return teamSelectionMutation{}, session.ErrInvalidSessionCommand
	}
	return teamSelectionMutation{original: intent.Source, selection: intent.Selection, until: until, before: before, after: before + 1}, nil
}

func (i teamSelectionMutation) rowArgs() []any {
	var organizationID, teamID any
	if i.selection.TeamID != "" {
		organizationID, teamID = i.selection.OrganizationID, i.selection.TeamID
	}
	return []any{string(i.selection.TenantID), i.selection.SessionID,
		strconv.FormatUint(uint64(i.selection.SessionVersion), 10), strconv.FormatUint(i.after, 10), organizationID, teamID}
}

// Apply fences the original stored session and changes only its preference row.
// The separate preference revision survives an explicit clear. Competing
// originals cannot overwrite each other's revision. The returned receipt is
// provisional and any error must abort the complete organization command.
func (e *TeamSelectionEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) (identity.FeatureReceipt, error) {
	if e == nil || e.table == "" || ctx == nil {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	intent, err := teamSelectionIntent(w, owner, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer cancel()
	if err := RequireSession(bounded, w, e.config, intent.original); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := requireOriginalSessionWindow(bounded, w, intent.original, intent.until); err != nil {
		return identity.FeatureReceipt{}, err
	}

	args := intent.rowArgs()
	var affected int64
	if intent.before == 0 {
		affected, err = w.Exec(bounded, `INSERT INTO `+e.table+`
 (tenant_id,session_id,session_version,preference_version,organization_id,team_id)
 VALUES($1,$2,$3::numeric,$4::numeric,$5,$6)
 ON CONFLICT (tenant_id,session_id) DO NOTHING`, args...)
	} else {
		args = append(args, strconv.FormatUint(intent.before, 10))
		affected, err = w.Exec(bounded, `UPDATE `+e.table+`
 SET session_version=$3::numeric,preference_version=$4::numeric,organization_id=$5,team_id=$6
 WHERE tenant_id=$1 AND session_id=$2 AND preference_version=$7::numeric`, args...)
	}
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if affected != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: session.TeamSelectionOperation(), BeforeVersion: intent.before, AfterVersion: intent.after}, nil
}

// Check verifies the provisional selection inside the same Work. It confirms
// the original session and expiry again; neither a newer preference nor
// this row alone proves a historical command's outcome.
func (e *TeamSelectionEffect) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if e == nil || e.table == "" || ctx == nil {
		return session.ErrInvalidSessionCommand
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	intent, err := teamSelectionIntent(w, owner, command)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer cancel()
	rows, err := w.Query(bounded, `SELECT session_version=$3::numeric AND preference_version=$4::numeric
 AND organization_id IS NOT DISTINCT FROM $5::text AND team_id IS NOT DISTINCT FROM $6::text
 FROM `+e.table+` WHERE tenant_id=$1 AND session_id=$2`, intent.rowArgs()...)
	if err != nil {
		return err
	}
	var same bool
	err = readSessionAdmission(rows, &same)
	rows.Close()
	if err != nil {
		return admissionError(bounded, err)
	}
	if !same {
		return identity.ConflictError{}
	}
	if err := RequireSession(bounded, w, e.config, intent.original); err != nil {
		return err
	}
	return requireOriginalSessionWindow(bounded, w, intent.original, intent.until)
}
