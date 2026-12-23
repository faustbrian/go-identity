package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

const (
	platformBuiltinUpgradeAction = "identity.platform.catalog.upgrade-builtins"
	platformBuiltinUpgradeRecord = "platform_catalog_upgrade"
)

// PlatformCatalogUpgradeRequest runs one built-in catalog upgrade. Operator
// is the service account that runs deployment setup; Administrator is an
// existing, active control-plane user the command is journaled for, as
// InitializeCatalog's is, and it changes nothing about that user.
type PlatformCatalogUpgradeRequest struct {
	Operator      authorization.Subject
	Administrator identity.UserID
}

// PlatformCatalogUpgradeResult is one upgrade command's original outcome.
// Added lists the built-in statement IDs it gave the built-in role (adding
// each to the catalog first when absent); Replaced lists the built-in
// statements whose body it brought back to this release's, each with what
// the new body reaches beyond the built-in role. Both empty means the
// catalog already matched and no revision was written.
type PlatformCatalogUpgradeResult struct {
	Snapshot PlatformCatalogSnapshot
	Added    []authorization.StatementID
	Replaced []PlatformBuiltinReplacement
}

// PlatformBuiltinImpactLimit bounds the operator roles listed per replaced
// built-in statement.
const PlatformBuiltinImpactLimit = 8

// PlatformBuiltinReplacement is one replaced built-in statement and its reach
// outside the built-in role: the operator-made roles that hold it (RoleCount,
// with up to PlatformBuiltinImpactLimit of them in Roles, sorted) and the
// direct user assignments of it (AssignmentCount, in every tenant). A
// replaced body changes what each of them grants, so operators should review
// them.
type PlatformBuiltinReplacement struct {
	StatementID     authorization.StatementID `json:"statement_id"`
	Roles           []authorization.RoleID    `json:"roles"`
	RoleCount       int                       `json:"role_count"`
	AssignmentCount int                       `json:"assignment_count"`
}

// platformBuiltinChange is what an upgrade does to one catalog: the built-in
// statements to add, the built-in statements whose body to replace, and the
// built-in role's missing statement IDs. All are sorted by ID.
type platformBuiltinChange struct {
	Missing  []authorization.StatementID `json:"missing"`
	Replaced []authorization.StatementID `json:"replaced"`
	Added    []authorization.StatementID `json:"added"`
	// Impact is each replaced statement's reach, in Replaced's order.
	Impact []PlatformBuiltinReplacement `json:"impact"`
}

func (c platformBuiltinChange) empty() bool {
	return len(c.Missing) == 0 && len(c.Replaced) == 0 && len(c.Added) == 0
}

func (c platformBuiltinChange) equal(o platformBuiltinChange) bool {
	return slices.Equal(c.Missing, o.Missing) && slices.Equal(c.Replaced, o.Replaced) && slices.Equal(c.Added, o.Added) &&
		slices.EqualFunc(c.Impact, o.Impact, func(a, b PlatformBuiltinReplacement) bool {
			return a.StatementID == b.StatementID && slices.Equal(a.Roles, b.Roles) && a.RoleCount == b.RoleCount && a.AssignmentCount == b.AssignmentCount
		})
}

// platformRows is the row reader both a pool and a Work return.
type platformRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

// platformBuiltinImpact counts, for each replaced statement, the
// operator-made roles holding it, lists up to PlatformBuiltinImpactLimit of
// them, and counts its direct user assignments.
func platformBuiltinImpact(ctx context.Context, query func(context.Context, string, ...any) (platformRows, error), global string, replaced []authorization.StatementID) ([]PlatformBuiltinReplacement, error) {
	out := make([]PlatformBuiltinReplacement, 0, len(replaced))
	read := func(sql string, args ...any) ([]string, error) {
		rows, err := query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var values []string
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				return nil, identity.UnavailableError{}
			}
			values = append(values, value)
		}
		return values, rows.Err()
	}
	for _, id := range replaced {
		impact := PlatformBuiltinReplacement{StatementID: id, Roles: []authorization.RoleID{}}
		counts, err := read(`SELECT (SELECT count(*) FROM identity.platform_role_statements m JOIN identity.platform_roles r USING(global_authority_id,role_id) WHERE m.global_authority_id=$1 AND m.statement_id=$2 AND NOT r.builtin)::text
 UNION ALL SELECT (SELECT count(*) FROM identity.user_role_assignments WHERE statement_ids @> jsonb_build_array($2::text))::text`, global, string(id))
		if err != nil {
			return nil, err
		}
		if len(counts) != 2 {
			return nil, identity.UnavailableError{}
		}
		if impact.RoleCount, err = strconv.Atoi(counts[0]); err != nil {
			return nil, identity.UnavailableError{}
		}
		if impact.AssignmentCount, err = strconv.Atoi(counts[1]); err != nil {
			return nil, identity.UnavailableError{}
		}
		roles, err := read(`SELECT m.role_id FROM identity.platform_role_statements m JOIN identity.platform_roles r USING(global_authority_id,role_id) WHERE m.global_authority_id=$1 AND m.statement_id=$2 AND NOT r.builtin ORDER BY m.role_id LIMIT 8`, global, string(id))
		if err != nil {
			return nil, err
		}
		for _, role := range roles {
			impact.Roles = append(impact.Roles, authorization.RoleID(role))
		}
		out = append(out, impact)
	}
	return out, nil
}

// diffPlatformBuiltins compares a catalog's built-in rows with this release's.
// statements maps each present built-in-ID statement to its body and builtin
// flag; held is the built-in role's statement IDs, or nil when the catalog
// has no built-in administrator role. A built-in ID held by an operator
// statement, a retiring built-in or a missing role is ConflictError.
func diffPlatformBuiltins(builtins []platformCatalogStatement, role platformCatalogRole, statements map[authorization.StatementID]platformBuiltinRow, held []authorization.StatementID, roleOK bool) (platformBuiltinChange, error) {
	var out platformBuiltinChange
	if !roleOK {
		return out, identity.ConflictError{}
	}
	for _, statement := range builtins {
		row, ok := statements[statement.ID]
		switch {
		case !ok:
			out.Missing = append(out.Missing, statement.ID)
		case !row.builtin || row.retiring:
			// Never take over an operator statement or revive a retiring one.
			return platformBuiltinChange{}, identity.ConflictError{}
		case !bytes.Equal(row.body, statement.Body):
			out.Replaced = append(out.Replaced, statement.ID)
		}
	}
	out.Added = adminAdded(held, role.Statements)
	slices.Sort(out.Missing)
	slices.Sort(out.Replaced)
	slices.Sort(out.Added)
	return out, nil
}

type platformBuiltinRow struct {
	body              []byte
	builtin, retiring bool
}

// UpgradeBuiltins brings an already seeded catalog's built-ins up to this
// release's, in one new catalog revision: every built-in statement the catalog
// lacks is added, every built-in statement whose body differs from this
// release's is replaced by a new version of itself, and the built-in
// platform.administrator role gains every built-in statement it lacks. It
// never removes a statement or role and never touches an operator-made one;
// built-ins are immutable through the routes, so a replaced body can only be
// an earlier release's. Role holders hold the role ID and need nothing. When
// nothing differs it writes no revision.
//
// Each call is a fresh original command, audited with the operator as its
// service actor, its counts and whether it changed anything, and journaled
// in the control-plane tenant; a failed attempt is simply run again. Deploy
// tooling runs it on every release, after InitializeCatalog. An uninitialized
// catalog is identity.UnavailableError. A built-in ID held as an operator
// statement or retiring, a missing administrator role, or a catalog that
// changed between the preflight and the command, is identity.ConflictError
// and changes nothing.
func (s *PlatformCatalogSetup) UpgradeBuiltins(ctx context.Context, r PlatformCatalogUpgradeRequest) (PlatformCatalogUpgradeResult, error) {
	var zero PlatformCatalogUpgradeResult
	if s == nil || ctx == nil || r.Operator.Kind != authorization.SubjectServiceAccount || !adminDirectoryID(string(r.Operator.ID)) || !adminDirectoryID(string(r.Administrator)) {
		return zero, identity.InvalidInputError{Field: "platform_catalog_upgrade"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	var status string
	if err := s.pool.Raw().QueryRow(bounded, `SELECT status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(s.config.ControlPlaneTenantID), string(r.Administrator)).Scan(&status); err != nil || status != string(identity.StatusActive) {
		return zero, identity.InvalidInputError{Field: "administrator"}
	}
	planned, err := s.previewBuiltinUpgrade(bounded)
	if err != nil {
		return zero, err
	}
	wire, err := json.Marshal(planned)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	impact, err := json.Marshal(nonNilImpact(planned.Impact))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	global := s.config.Catalog.c.GlobalAuthorityID
	id, err := identity.NewCommandID()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	outcome := "upgraded"
	if planned.empty() {
		outcome = "unchanged"
	}
	q := &platformInitPhase{service: s, operator: identity.ActorID(r.Operator.ID), record: string(id), action: platformBuiltinUpgradeAction, subject: platformBuiltinUpgradeRecord, event: "identity.platform.catalog.builtins_upgraded.v1",
		attributes: map[string]string{"platform.builtins.outcome": outcome, "platform.builtins.statements_added": strconv.Itoa(len(planned.Missing)), "platform.builtins.replaced": strconv.Itoa(len(planned.Replaced)), "platform.builtins.role_added": strconv.Itoa(len(planned.Added)), "platform.builtins.replaced_impact": string(impact)},
		exists:     `SELECT EXISTS(SELECT 1 FROM identity.platform_builtin_upgrades WHERE global_authority_id=$1 AND command_id=$2)`}
	q.apply = func(ctx context.Context, w Work) error {
		return s.applyBuiltinUpgrade(ctx, w, q, planned)
	}
	q.binding = identity.CommandBinding{CommandID: id, TenantID: s.config.ControlPlaneTenantID, UserID: r.Administrator, ActorID: q.operator, ActorKind: authzv3.SubjectServiceAccount, OperationID: platformBuiltinUpgradeAction, PolicyID: s.config.PolicyID, PolicyVersion: 1, SchemaID: q.operation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: q.record}
	q.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: q.binding, Operation: q.operation(), Fields: []identity.FeatureField{
		{Name: "platform.catalog.global-authority", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: global}},
		// The planned change is frozen into the intent and the audit; the
		// Work refuses to apply any other.
		{Name: "platform.builtins.change", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(wire)}},
	}})
	if err != nil {
		return zero, identity.InvalidInputError{Field: "platform_catalog_upgrade"}
	}
	if err := q.execute(bounded); err != nil {
		return zero, err
	}
	return s.builtinUpgradeResult(bounded, id)
}

// previewBuiltinUpgrade reads the built-in rows outside any Work, so the
// command and its audit name the change before it runs.
func (s *PlatformCatalogSetup) previewBuiltinUpgrade(ctx context.Context) (platformBuiltinChange, error) {
	global := s.config.Catalog.c.GlobalAuthorityID
	var initialized bool
	if err := s.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_authorities WHERE global_authority_id=$1)`, global).Scan(&initialized); err != nil {
		return platformBuiltinChange{}, platformFailure(ctx, err)
	}
	if !initialized {
		return platformBuiltinChange{}, identity.UnavailableError{}
	}
	builtins, role, err := platformBuiltinCatalog()
	if err != nil {
		return platformBuiltinChange{}, err
	}
	ids := make([]string, len(builtins))
	for i, statement := range builtins {
		ids[i] = string(statement.ID)
	}
	rows, err := s.pool.Raw().Query(ctx, `SELECT statement_id,body,builtin,retiring FROM identity.platform_statements WHERE global_authority_id=$1 AND statement_id=ANY($2)`, global, ids)
	if err != nil {
		return platformBuiltinChange{}, platformFailure(ctx, err)
	}
	present := map[authorization.StatementID]platformBuiltinRow{}
	for rows.Next() {
		var id string
		var row platformBuiltinRow
		if err := rows.Scan(&id, &row.body, &row.builtin, &row.retiring); err != nil {
			rows.Close()
			return platformBuiltinChange{}, identity.UnavailableError{}
		}
		present[authorization.StatementID(id)] = row
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return platformBuiltinChange{}, platformFailure(ctx, err)
	}
	var builtin, retiring bool
	err = s.pool.Raw().QueryRow(ctx, `SELECT builtin,retiring FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id=$2`, global, string(role.ID)).Scan(&builtin, &retiring)
	roleOK := err == nil && builtin && !retiring
	held := []authorization.StatementID{}
	if roleOK {
		rows, err := s.pool.Raw().Query(ctx, `SELECT statement_id FROM identity.platform_role_statements WHERE global_authority_id=$1 AND role_id=$2`, global, string(role.ID))
		if err != nil {
			return platformBuiltinChange{}, platformFailure(ctx, err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return platformBuiltinChange{}, identity.UnavailableError{}
			}
			held = append(held, authorization.StatementID(id))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return platformBuiltinChange{}, platformFailure(ctx, err)
		}
	}
	change, err := diffPlatformBuiltins(builtins, role, present, held, roleOK)
	if err != nil {
		return platformBuiltinChange{}, err
	}
	change.Impact, err = platformBuiltinImpact(ctx, func(ctx context.Context, sql string, args ...any) (platformRows, error) {
		return s.pool.Raw().Query(ctx, sql, args...)
	}, global, change.Replaced)
	if err != nil {
		return platformBuiltinChange{}, platformFailure(ctx, err)
	}
	return change, nil
}

// applyBuiltinUpgrade locks the catalog revision, recomputes the change from
// the complete current catalog, requires it to be the planned one, writes it
// in one revision advance, and records the upgrade.
func (s *PlatformCatalogSetup) applyBuiltinUpgrade(ctx context.Context, w Work, q *platformInitPhase, planned platformBuiltinChange) error {
	global := s.config.Catalog.c.GlobalAuthorityID
	command := q.binding.CommandID
	rows, err := w.Query(ctx, `SELECT policy_version FROM identity.platform_authorities WHERE global_authority_id=$1 FOR UPDATE`, global)
	if err != nil {
		return err
	}
	var policy int64
	found := rows.Next()
	if found && (rows.Scan(&policy) != nil || rows.Next()) {
		rows.Close()
		return identity.UnavailableError{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !found || policy < 1 {
		return identity.UnavailableError{}
	}
	from := authorization.Revision(policy)
	state, err := loadPlatformCatalogState(ctx, w, global)
	if err != nil {
		return err
	}
	builtins, builtinRole, err := platformBuiltinCatalog()
	if err != nil {
		return err
	}
	present := map[authorization.StatementID]platformBuiltinRow{}
	for _, statement := range builtins {
		if current, _, ok := state.statement(statement.ID); ok {
			present[statement.ID] = platformBuiltinRow{body: current.Body, builtin: state.builtin[statement.ID], retiring: current.Retiring}
		}
	}
	role, _, roleFound := state.role(PlatformAdministratorRoleID)
	roleOK := roleFound && state.builtinRole[PlatformAdministratorRoleID] && !role.Retiring
	change, err := diffPlatformBuiltins(builtins, builtinRole, present, role.Statements, roleOK)
	if err != nil {
		return identity.ConflictError{CommandID: command}
	}
	// Role holdings are fixed under the catalog lock; role sets, the only
	// writers of direct assignments, wait on it too.
	if change.Impact, err = platformBuiltinImpact(ctx, func(ctx context.Context, sql string, args ...any) (platformRows, error) {
		return w.Query(ctx, sql, args...)
	}, global, change.Replaced); err != nil {
		return err
	}
	if !change.equal(planned) {
		// The catalog changed since the preflight named this change.
		return identity.ConflictError{CommandID: command}
	}
	if change.empty() {
		return s.recordBuiltinUpgrade(ctx, w, q, from, from, change)
	}
	seed := map[authorization.StatementID]platformCatalogStatement{}
	for _, statement := range builtins {
		seed[statement.ID] = statement
	}
	next := state
	for _, id := range change.Missing {
		next = next.withStatement(seed[id])
	}
	replaced := make([]platformCatalogStatement, 0, len(change.Replaced))
	for _, id := range change.Replaced {
		current, _, _ := state.statement(id)
		upgraded := platformCatalogStatement{ID: id, Version: current.Version + 1, Body: seed[id].Body}
		replaced = append(replaced, upgraded)
		next = next.withStatement(upgraded)
	}
	upgradedRole := role
	if len(change.Added) > 0 {
		statements := append(slices.Clone(role.Statements), change.Added...)
		slices.Sort(statements)
		if len(statements) > 256 {
			return identity.ConflictError{CommandID: command}
		}
		upgradedRole = platformCatalogRole{ID: role.ID, Version: role.Version + 1, Name: role.Name, Statements: statements}
		next = next.withRole(upgradedRole)
	}
	if len(next.statements) > PlatformCatalogMaxStatements {
		return identity.ConflictError{CommandID: command}
	}
	// The revision advances first, before any history row that references it.
	to, err := advancePlatformCatalog(ctx, w, global, from, command, next)
	if err != nil {
		return err
	}
	for _, id := range change.Missing {
		statement := seed[id]
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statements(global_authority_id,statement_id,version,body,builtin,retiring) VALUES($1,$2,$3,$4,true,false)`, global, string(statement.ID), int64(statement.Version), statement.Body); err != nil {
			return err
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,$5,false)`, global, string(statement.ID), int64(statement.Version), int64(to), statement.Body); err != nil {
			return err
		}
	}
	for _, statement := range replaced {
		updated, err := w.Exec(ctx, `UPDATE identity.platform_statements SET version=$3,body=$4 WHERE global_authority_id=$1 AND statement_id=$2 AND version=$5 AND builtin AND NOT retiring`, global, string(statement.ID), int64(statement.Version), statement.Body, int64(statement.Version-1))
		if err != nil {
			return err
		}
		if updated != 1 {
			return identity.ConflictError{CommandID: command}
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,$5,false)`, global, string(statement.ID), int64(statement.Version), int64(to), statement.Body); err != nil {
			return err
		}
	}
	if len(change.Added) > 0 {
		updated, err := w.Exec(ctx, `UPDATE identity.platform_roles SET version=$3 WHERE global_authority_id=$1 AND role_id=$2 AND version=$4 AND builtin AND NOT retiring`, global, string(role.ID), int64(upgradedRole.Version), int64(role.Version))
		if err != nil {
			return err
		}
		if updated != 1 {
			return identity.ConflictError{CommandID: command}
		}
		addedWire, err := json.Marshal(change.Added)
		if err != nil {
			return identity.UnavailableError{}
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_statements(global_authority_id,role_id,statement_id) SELECT $1,$2,id FROM jsonb_array_elements_text($3::jsonb) id`, global, string(role.ID), string(addedWire)); err != nil {
			return err
		}
		statementsWire, err := json.Marshal(upgradedRole.Statements)
		if err != nil {
			return identity.UnavailableError{}
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,$3,$4,$5,$6::jsonb,false)`, global, string(role.ID), int64(upgradedRole.Version), int64(to), role.Name, string(statementsWire)); err != nil {
			return err
		}
	}
	return s.recordBuiltinUpgrade(ctx, w, q, from, to, change)
}

func (s *PlatformCatalogSetup) recordBuiltinUpgrade(ctx context.Context, w Work, q *platformInitPhase, from, to authorization.Revision, change platformBuiltinChange) error {
	added, err := json.Marshal(nonNilIDs(change.Added))
	if err != nil {
		return identity.UnavailableError{}
	}
	replaced, err := json.Marshal(nonNilImpact(change.Impact))
	if err != nil {
		return identity.UnavailableError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO identity.platform_builtin_upgrades(command_id,global_authority_id,operator,from_policy_version,policy_version,added,replaced,upgraded_at) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,clock_timestamp())`,
		string(q.binding.CommandID), s.config.Catalog.c.GlobalAuthorityID, string(q.operator), int64(from), int64(to), string(added), string(replaced))
	return err
}

func nonNilImpact(impact []PlatformBuiltinReplacement) []PlatformBuiltinReplacement {
	if impact == nil {
		return []PlatformBuiltinReplacement{}
	}
	return impact
}

func nonNilIDs(ids []authorization.StatementID) []authorization.StatementID {
	if ids == nil {
		return []authorization.StatementID{}
	}
	return ids
}

// builtinUpgradeResult reads the command's own upgrade row and the snapshot
// of the revision it left, never the catalog's later state.
func (s *PlatformCatalogSetup) builtinUpgradeResult(ctx context.Context, command identity.CommandID) (PlatformCatalogUpgradeResult, error) {
	var version int64
	var digest, added, replaced []byte
	var statements, roles int32
	err := s.pool.Raw().QueryRow(ctx, `SELECT v.policy_version,v.catalog_digest,v.statement_count,v.role_count,u.added::text,u.replaced::text FROM identity.platform_builtin_upgrades u
 JOIN identity.platform_policy_versions v USING(global_authority_id,policy_version) WHERE u.global_authority_id=$1 AND u.command_id=$2`, s.config.Catalog.c.GlobalAuthorityID, string(command)).Scan(&version, &digest, &statements, &roles, &added, &replaced)
	if err != nil {
		return PlatformCatalogUpgradeResult{}, identity.UnknownCommitError{CommandID: command}
	}
	snapshot, err := platformSnapshot(version, digest, statements, roles)
	if err != nil {
		return PlatformCatalogUpgradeResult{}, err
	}
	out := PlatformCatalogUpgradeResult{Snapshot: snapshot}
	if json.Unmarshal(added, &out.Added) != nil || json.Unmarshal(replaced, &out.Replaced) != nil {
		return PlatformCatalogUpgradeResult{}, identity.UnavailableError{}
	}
	return out, nil
}
