package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const (
	platformBootstrapAction = "identity.platform.bootstrap-administrator"
	// platformBootstrapRecord is the bootstrap command's plan and audit
	// subject type.
	platformBootstrapRecord = "platform_bootstrap"
)

// PlatformBootstrapRequest makes the deployment's first platform
// administrator, once. Operator is the service account that runs deployment
// setup; Capability is the one-time bootstrap secret whose SHA-256 the
// deployment provisioned as PlatformCatalogSetupConfig.BootstrapCapability;
// Administrator is an existing, active control-plane user; Roles are the
// platform roles to give it, sorted and duplicate-free, and empty means
// platform.administrator. It carries no request key: bootstrap runs once.
type PlatformBootstrapRequest struct {
	Operator      authorization.Subject
	Capability    []byte
	Administrator identity.UserID
	Roles         []authorization.RoleID
}

// Format redacts the bootstrap capability.
func (PlatformBootstrapRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PlatformBootstrapRequest(redacted)"))
}

// MarshalJSON refuses to serialize the bootstrap capability.
func (PlatformBootstrapRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "platform_bootstrap_capability"}
}

// MarshalText refuses to serialize the bootstrap capability.
func (PlatformBootstrapRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "platform_bootstrap_capability"}
}

// PlatformBootstrapResult is the committed, disabled-after-use bootstrap: the
// catalog policy version it assigned at, the administrator's resulting user
// authority version and the immutable audit record ID.
type PlatformBootstrapResult struct {
	Disabled             bool
	Administrator        identity.UserID
	Roles                []authorization.RoleID
	CatalogPolicyVersion authorization.Revision
	UserAuthorityVersion uint64
	AuditEventID         string
}

// BootstrapAdministrator is the out-of-band identity.platform.bootstrap-
// administrator operation: never an HTTP handler or OpenAPI operation. One
// original command in the control-plane tenant, audited with the operator as
// service actor, seeds the catalog if it is not yet initialized, gives the
// administrator the roles in addition to any it holds, advances its user
// authority version, and records the bootstrap, after which it is disabled.
//
// A wrong or unconfigured capability is ForbiddenError and writes nothing. An
// unknown role, a missing or inactive administrator or a non-service operator
// is InvalidInputError; a retiring role ConflictError. A second bootstrap for
// the deployment, whatever its inputs, is ConflictError, also after a first
// attempt whose outcome was unknown: the recorded bootstrap answers it.
func (s *PlatformCatalogSetup) BootstrapAdministrator(ctx context.Context, r PlatformBootstrapRequest) (PlatformBootstrapResult, error) {
	var zero PlatformBootstrapResult
	if s == nil || ctx == nil || r.Operator.Kind != authorization.SubjectServiceAccount || !adminDirectoryID(string(r.Operator.ID)) || !adminDirectoryID(string(r.Administrator)) {
		return zero, identity.InvalidInputError{Field: "platform_bootstrap"}
	}
	// The capability is checked first, in constant time, before any read.
	if s.config.BootstrapCapability == ([32]byte{}) || len(r.Capability) == 0 {
		return zero, identity.ForbiddenError{}
	}
	presented := sha256.Sum256(r.Capability)
	if subtle.ConstantTimeCompare(presented[:], s.config.BootstrapCapability[:]) != 1 {
		return zero, identity.ForbiddenError{}
	}
	roles := slices.Clone(r.Roles)
	if len(roles) == 0 {
		roles = []authorization.RoleID{PlatformAdministratorRoleID}
	}
	if len(roles) > 128 || !slices.IsSorted(roles) || len(slices.Compact(slices.Clone(roles))) != len(roles) {
		return zero, identity.InvalidInputError{Field: "roles"}
	}
	for _, role := range roles {
		if _, err := authorization.NewRoleID(string(role)); err != nil {
			return zero, identity.InvalidInputError{Field: "roles"}
		}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	tenant := string(s.config.ControlPlaneTenantID)
	var status string
	if err := s.pool.Raw().QueryRow(bounded, `SELECT status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, tenant, string(r.Administrator)).Scan(&status); err != nil || status != string(identity.StatusActive) {
		return zero, identity.InvalidInputError{Field: "administrator"}
	}
	global := s.config.Catalog.c.GlobalAuthorityID
	var done bool
	if err := s.pool.Raw().QueryRow(bounded, `SELECT EXISTS(SELECT 1 FROM identity.platform_bootstraps WHERE global_authority_id=$1)`, global).Scan(&done); err != nil {
		return zero, platformFailure(bounded, err)
	}
	if done {
		return zero, identity.ConflictError{}
	}
	if err := s.bootstrapRolesKnown(bounded, roles); err != nil {
		return zero, err
	}
	// Each attempt is a fresh command: the bootstrap row's primary key keeps
	// it to one, so a failed attempt never blocks the next.
	id, err := identity.NewCommandID()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	wire, err := json.Marshal(roles)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	q := &platformInitPhase{service: s, operator: identity.ActorID(r.Operator.ID), record: platformCatalogKey(global), action: platformBootstrapAction, subject: platformBootstrapRecord, event: "identity.platform.administrator_bootstrapped.v1",
		attributes: map[string]string{"platform.bootstrap.administrator": string(r.Administrator), "platform.bootstrap.roles": strings.Join(roleStrings(roles), ",")},
		exists:     `SELECT EXISTS(SELECT 1 FROM identity.platform_bootstraps WHERE global_authority_id=$1 AND command_id=$2)`}
	q.apply = func(ctx context.Context, w Work) error {
		return s.applyBootstrap(ctx, w, q, r.Administrator, roles)
	}
	q.binding = identity.CommandBinding{CommandID: id, TenantID: s.config.ControlPlaneTenantID, UserID: r.Administrator, ActorID: q.operator, ActorKind: authzv3.SubjectServiceAccount, OperationID: platformBootstrapAction, PolicyID: s.config.PolicyID, PolicyVersion: 1, SchemaID: q.operation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: q.record}
	q.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: q.binding, Operation: q.operation(), Fields: []identity.FeatureField{
		{Name: "platform.bootstrap.administrator", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Administrator)}},
		{Name: "platform.bootstrap.roles", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(wire)}},
	}})
	if err != nil {
		return zero, identity.InvalidInputError{Field: "platform_bootstrap"}
	}
	if err := q.execute(bounded); err != nil {
		return zero, err
	}
	return s.bootstrapResult(bounded, q.binding.CommandID)
}

// applyBootstrap seeds the catalog when absent, then assigns the roles under
// the catalog's share lock and the user's row lock, and records the bootstrap.
func (s *PlatformCatalogSetup) applyBootstrap(ctx context.Context, w Work, q *platformInitPhase, administrator identity.UserID, roles []authorization.RoleID) error {
	catalog := s.config.Catalog
	global := catalog.c.GlobalAuthorityID
	tenant := string(s.config.ControlPlaneTenantID)
	command := q.binding.CommandID
	// A concurrent bootstrap waits here and then fails on the primary key.
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_authorities WHERE global_authority_id=$1)`, global)
	if err != nil {
		return err
	}
	var initialized bool
	if !rows.Next() || rows.Scan(&initialized) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.UnavailableError{}
	}
	rows.Close()
	if !initialized {
		if _, err := catalog.InitializePlatformCatalog(ctx, w); err != nil {
			return err
		}
	}
	rows, err = w.Query(ctx, `SELECT policy_version FROM identity.platform_authorities WHERE global_authority_id=$1 FOR SHARE`, global)
	if err != nil {
		return err
	}
	var policy int64
	if !rows.Next() || rows.Scan(&policy) != nil || rows.Next() || rows.Err() != nil || policy < 1 {
		rows.Close()
		return identity.UnavailableError{}
	}
	rows.Close()
	rev := authorization.Revision(policy)
	// The preflight checked the roles; one gone since is a conflict.
	known, err := catalog.ContainsAssignment(ctx, w, rev, roles, nil)
	if err != nil {
		return err
	}
	if !known {
		return identity.ConflictError{CommandID: command}
	}
	retiring, _, err := catalog.Retiring(ctx, w, rev, roles, nil)
	if err != nil {
		return err
	}
	if len(retiring) != 0 {
		return identity.ConflictError{CommandID: command}
	}
	version, status, err := lockAdminUser(ctx, w, tenant, administrator)
	if err != nil {
		return err
	}
	if status != string(identity.StatusActive) || version == ^uint64(0) {
		return identity.ConflictError{CommandID: command}
	}
	current, err := readAdminAssignment(ctx, w, tenant, administrator)
	if err != nil {
		return err
	}
	if len(current.roles)+len(adminAdded(current.roles, roles)) > 128 {
		return identity.ConflictError{CommandID: command}
	}
	after := adminAssignment{roles: slices.Clone(current.roles), statements: slices.Clone(current.statements)}
	after.roles = append(after.roles, adminAdded(current.roles, roles)...)
	slices.Sort(after.roles)
	roleWire, statementWire, err := after.wire()
	if err != nil {
		return identity.UnavailableError{}
	}
	now := s.config.Clock.Now().UTC().Truncate(time.Microsecond)
	if _, err := w.Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,$4::jsonb,$5)
 ON CONFLICT(tenant_id,user_id) DO UPDATE SET role_ids=EXCLUDED.role_ids,statement_ids=EXCLUDED.statement_ids,updated_at=EXCLUDED.updated_at`, tenant, string(administrator), roleWire, statementWire, now); err != nil {
		return err
	}
	next := strconv.FormatUint(version+1, 10)
	if _, err := w.Exec(ctx, `INSERT INTO identity.user_role_assignment_updates(command_id,tenant_id,user_id,actor_id,authority_version,role_ids,statement_ids,committed_at) VALUES($1,$2,$3,$4,$5::numeric,$6::jsonb,$7::jsonb,$8)`, string(command), tenant, string(administrator), string(q.operator), next, roleWire, statementWire, now); err != nil {
		return err
	}
	count, err := w.Exec(ctx, `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND authority_version=$3::numeric`, tenant, string(administrator), strconv.FormatUint(version, 10))
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{CommandID: command}
	}
	granted, err := json.Marshal(roles)
	if err != nil {
		return identity.UnavailableError{}
	}
	inserted, err := w.Exec(ctx, `INSERT INTO identity.platform_bootstraps(global_authority_id,command_id,administrator,roles,catalog_policy_version,user_authority_version,audit_event_id,used_at) VALUES($1,$2,$3,$4::jsonb,$5,$6::numeric,$7,$8) ON CONFLICT(global_authority_id) DO NOTHING`, global, string(command), string(administrator), string(granted), policy, next, q.auditID, now)
	if err != nil {
		return err
	}
	if inserted != 1 {
		return identity.ConflictError{CommandID: command}
	}
	return nil
}

// BootstrapStatus reports the deployment's recorded bootstrap, if any, so
// deploy tooling can confirm an attempt whose outcome was unknown. It reads
// only and needs no capability: the record holds no secret.
func (s *PlatformCatalogSetup) BootstrapStatus(ctx context.Context) (PlatformBootstrapResult, bool, error) {
	if s == nil || ctx == nil {
		return PlatformBootstrapResult{}, false, identity.InvalidInputError{Field: "platform_bootstrap_status"}
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	var command string
	err := s.pool.Raw().QueryRow(bounded, `SELECT command_id FROM identity.platform_bootstraps WHERE global_authority_id=$1`, s.config.Catalog.c.GlobalAuthorityID).Scan(&command)
	if errors.Is(err, pgx.ErrNoRows) {
		return PlatformBootstrapResult{}, false, nil
	}
	if err != nil {
		return PlatformBootstrapResult{}, false, platformFailure(bounded, err)
	}
	out, err := s.bootstrapResult(bounded, identity.CommandID(command))
	if err != nil {
		return PlatformBootstrapResult{}, false, identity.UnavailableError{}
	}
	return out, true, nil
}

// bootstrapResult reads the recorded bootstrap the command wrote.
func (s *PlatformCatalogSetup) bootstrapResult(ctx context.Context, command identity.CommandID) (PlatformBootstrapResult, error) {
	var administrator, roles, authority, audit string
	var policy int64
	err := s.pool.Raw().QueryRow(ctx, `SELECT administrator,roles::text,catalog_policy_version,user_authority_version::text,audit_event_id FROM identity.platform_bootstraps WHERE global_authority_id=$1 AND command_id=$2`, s.config.Catalog.c.GlobalAuthorityID, string(command)).Scan(&administrator, &roles, &policy, &authority, &audit)
	if err != nil {
		return PlatformBootstrapResult{}, identity.UnknownCommitError{CommandID: command}
	}
	var granted []authorization.RoleID
	version, versionErr := strconv.ParseUint(authority, 10, 64)
	if json.Unmarshal([]byte(roles), &granted) != nil || versionErr != nil || policy < 1 {
		return PlatformBootstrapResult{}, identity.UnavailableError{}
	}
	return PlatformBootstrapResult{Disabled: true, Administrator: identity.UserID(administrator), Roles: granted, CatalogPolicyVersion: authorization.Revision(policy), UserAuthorityVersion: version, AuditEventID: audit}, nil
}

// bootstrapRolesKnown checks the roles before any command: each must exist
// and not be retiring, or, before the catalog is seeded, be a built-in role.
func (s *PlatformCatalogSetup) bootstrapRolesKnown(ctx context.Context, roles []authorization.RoleID) error {
	global := s.config.Catalog.c.GlobalAuthorityID
	var initialized bool
	if err := s.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_authorities WHERE global_authority_id=$1)`, global).Scan(&initialized); err != nil {
		return platformFailure(ctx, err)
	}
	if !initialized {
		for _, role := range roles {
			if role != PlatformAdministratorRoleID {
				return identity.InvalidInputError{Field: "roles"}
			}
		}
		return nil
	}
	wire, err := json.Marshal(roles)
	if err != nil {
		return identity.UnavailableError{}
	}
	var known, retiring int
	if err := s.pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE retiring) FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id IN (SELECT jsonb_array_elements_text($2::jsonb))`, global, string(wire)).Scan(&known, &retiring); err != nil {
		return platformFailure(ctx, err)
	}
	if known != len(roles) {
		return identity.InvalidInputError{Field: "roles"}
	}
	if retiring != 0 {
		return identity.ConflictError{}
	}
	return nil
}
