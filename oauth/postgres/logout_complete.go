package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const (
	logoutCompleteKind  = "provider_complete"
	logoutErrorKind     = "provider_error"
	logoutTimeoutKind   = "timeout"
	logoutSubject       = "oauth_logout"
	logoutCompleteAudit = "identity.oauth.complete_logout"
	logoutRawQueryLimit = 4096
)

// LogoutCompleteRequest carries the provider's return to CallbackURI. The
// transport supplies Origin from its trusted configuration and RawQuery from
// the request line, never from forwarding headers.
type LogoutCompleteRequest struct {
	TenantID identity.TenantID
	Origin   string
	RawQuery string
}

// Format redacts the one-use state.
func (LogoutCompleteRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.LogoutCompleteRequest(redacted)"))
}

// MarshalJSON refuses state serialization.
func (LogoutCompleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_logout"}
}

// MarshalText refuses state serialization.
func (LogoutCompleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_logout"}
}

// parseLogoutCallback accepts exactly one canonical state and the optional
// RP-Initiated Logout error parameters, each at most once.
func parseLogoutCallback(raw string) (string, string, error) {
	invalid := identity.InvalidInputError{Field: "oauth_logout_callback"}
	if len(raw) == 0 || len(raw) > logoutRawQueryLimit {
		return "", "", invalid
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", "", invalid
	}
	for name, value := range values {
		if len(value) != 1 || !slices.Contains([]string{"state", "error", "error_description", "error_uri"}, name) {
			return "", "", invalid
		}
	}
	state := values.Get("state")
	if !canonicalLogoutState(state) {
		return "", "", invalid
	}
	if _, failed := values["error"]; failed {
		return state, logoutErrorKind, nil
	}
	if len(values) != 1 {
		return "", "", invalid
	}
	return state, logoutCompleteKind, nil
}

// Complete consumes the committed logout state once, without a cookie. The
// consumption binds the callback origin: a state presented on another origin
// matches no row and stays usable. A late return settles as LogoutTimeout and
// a provider error as LogoutProviderError; neither redirects. A refused,
// replayed or unknown state never changes the already-revoked session. Only
// the request whose consumption is acknowledged discloses the final redirect.
func (s *LogoutService) Complete(ctx context.Context, request LogoutCompleteRequest) (out LogoutResult, err error) {
	if s == nil || s.config == nil || ctx == nil || !providerScopeID(string(request.TenantID)) {
		return out, identity.InvalidInputError{Field: "oauth_logout_complete"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = LogoutResult{}, identity.UnavailableError{}
		}
	}()
	p, err := s.admitLogoutCallback(ctx, request)
	if err != nil {
		return out, err
	}
	defer clear(p.wire)
	bound := p.bound
	b := p.binding()
	decision, err := s.config().Coordinator.AdmissionPolicy.Authorization.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: authorization.Revision(b.PolicyVersion), Request: authorization.Request{
			Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)},
			Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)},
		},
	})
	if err != nil {
		return out, err
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(b.PolicyVersion) {
		return out, identity.ForbiddenError{}
	}
	c, registry, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	command, err := p.command()
	if err != nil {
		return out, err
	}
	plan, err := p.plan(registry)
	if err != nil {
		return out, err
	}
	result, err := executeLogoutCommand(ctx, c, b, command, plan)
	if result.Outcome == identity.CommitOutcomeUnknown || result.Outcome == identity.CommitOutcomeInProgress {
		return LogoutResult{Outcome: LogoutUnknownReconciliation, Result: result}, nil
	}
	if err != nil {
		return out, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Binding != b || p.terminal == "" {
		return out, identity.ForbiddenError{}
	}
	switch p.terminal {
	case logoutTimeoutKind:
		return LogoutResult{Outcome: LogoutTimeout, Result: result}, nil
	case logoutErrorKind:
		return LogoutResult{Outcome: LogoutProviderError, Result: result}, nil
	case logoutCompleteKind:
		// The final target must still be allowlisted at completion.
		if _, allowed := s.finalRedirect[bound.FinalRedirect]; bound.FinalRedirect == "" || !allowed {
			return LogoutResult{Outcome: LogoutProviderComplete, Result: result}, nil
		}
		return LogoutResult{Outcome: LogoutRedirect, Result: result, redirect: bound.FinalRedirect}, nil
	default:
		return out, identity.UnavailableError{}
	}
}

// LogoutRateContext attributes callback quota to the provider and original
// logout transaction, never to raw browser state. Lifetime is the original
// configured interval, not a validity grant or a refreshed deadline.
type LogoutRateContext struct {
	ProviderID    string
	TransactionID string
	Lifetime      time.Duration
}

// CompleteRateSource authenticates pending callback custody without consuming
// it, so transport can meter this transaction before Complete repeats the
// checks. A late valid return is still attributed so Complete can settle it
// as a timeout.
func (s *LogoutService) CompleteRateSource(ctx context.Context, request LogoutCompleteRequest) (out LogoutRateContext, err error) {
	if s == nil || s.config == nil || ctx == nil || !providerScopeID(string(request.TenantID)) {
		return out, identity.InvalidInputError{Field: "oauth_logout_complete"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = LogoutRateContext{}, identity.UnavailableError{}
		}
	}()
	p, err := s.admitLogoutCallback(ctx, request)
	if err != nil {
		return out, err
	}
	defer clear(p.wire)
	return LogoutRateContext{ProviderID: p.bound.Profile.ID, TransactionID: string(p.row.StartCommandID), Lifetime: p.row.ExpiresAt.Sub(p.row.IssuedAt)}, nil
}

// admitLogoutCallback parses the return, finds its pending committed
// transaction on the request origin and opens the sealed binding.
func (s *LogoutService) admitLogoutCallback(ctx context.Context, request LogoutCompleteRequest) (*logoutCompletePhase, error) {
	state, kind, err := parseLogoutCallback(request.RawQuery)
	if err != nil {
		return nil, err
	}
	row, wire, err := s.pendingLogout(ctx, request.TenantID, request.Origin, state)
	if _, refused := errors.AsType[identity.ForbiddenError](err); refused {
		return nil, s.consumedLogout(ctx, request.TenantID, request.Origin, state, kind)
	}
	if err != nil {
		return nil, err
	}
	bound, err := s.envelope.open(ctx, row, wire)
	if err != nil {
		clear(wire)
		return nil, identity.ForbiddenError{}
	}
	return &logoutCompletePhase{service: s, row: row, bound: bound, wire: wire, requested: kind}, nil
}

// consumedLogout classifies a return for a state that is no longer pending.
// A completed state whose recorded provider result differs from this return
// is a conflict: two different provider results for one logout. The same
// result is a replay. A timeout records no provider result, so every later
// return is a replay. Unknown and foreign-origin states stay refused.
func (s *LogoutService) consumedLogout(ctx context.Context, tenant identity.TenantID, origin, state, kind string) error {
	keys := s.config().StateKeys
	versions := make([]int64, 0, len(keys))
	digests := make([][]byte, 0, len(keys))
	for version, key := range keys {
		digest := logoutStateDigest(tenant, key, state)
		versions, digests = append(versions, int64(version)), append(digests, digest[:])
	}
	rows, err := s.pool.Raw().Query(ctx, `SELECT t.state_key_version,t.state_digest,t.completion_kind
 FROM unnest($2::bigint[],$3::bytea[]) AS k(version,digest)
 JOIN `+s.table()+` t ON (t.tenant_id,t.state_key_version,t.state_digest)=($1,k.version,k.digest)
 WHERE t.callback_origin=$4 AND t.completed_at IS NOT NULL LIMIT 2`, string(tenant), versions, digests, origin)
	if err != nil {
		return contextOr(ctx, identity.UnavailableError{})
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return contextOr(ctx, identity.UnavailableError{})
		}
		return identity.ForbiddenError{}
	}
	var version int64
	var digest []byte
	var recorded string
	if rows.Scan(&version, &digest, &recorded) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	keyVersion, valid := logoutKeyVersion(version)
	if !valid {
		return identity.UnavailableError{}
	}
	want := logoutStateDigest(tenant, keys[keyVersion], state)
	if want == ([32]byte{}) || !hmac.Equal(digest, want[:]) {
		return identity.ForbiddenError{}
	}
	if recorded != logoutTimeoutKind && recorded != kind {
		return identity.ConflictError{}
	}
	return identity.ForbiddenError{}
}

// logoutKeyVersion narrows a stored state key version, which the schema
// bounds to 1..4294967295, refusing anything outside that range.
func logoutKeyVersion(version int64) (uint32, bool) {
	if version < 1 || version > math.MaxUint32 {
		return 0, false
	}
	return uint32(version), true
}

func (s *LogoutService) pendingSQL() string {
	return `SELECT t.state_key_version,t.state_digest,t.start_command_id,t.issued_at,t.expires_at,t.binding_envelope
 FROM unnest($2::bigint[],$3::bytea[]) AS k(version,digest)
 JOIN ` + s.table() + ` t ON (t.tenant_id,t.state_key_version,t.state_digest)=($1,k.version,k.digest)
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(t.tenant_id,t.start_purpose,t.start_command_id)
 WHERE t.callback_origin=$4 AND t.completed_at IS NULL AND c.state='committed' LIMIT 2`
}

func (s *LogoutService) pendingLogout(ctx context.Context, tenant identity.TenantID, origin, state string) (logoutRow, []byte, error) {
	keys := s.config().StateKeys
	selected := slices.Sorted(maps.Keys(keys))
	versions := make([]int64, 0, len(selected))
	digests := make([][]byte, 0, len(selected))
	for _, version := range selected {
		digest := logoutStateDigest(tenant, keys[version], state)
		versions, digests = append(versions, int64(version)), append(digests, digest[:])
	}
	rows, err := s.pool.Raw().Query(ctx, s.pendingSQL(), string(tenant), versions, digests, origin)
	if err != nil {
		return logoutRow{}, nil, contextOr(ctx, identity.UnavailableError{})
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return logoutRow{}, nil, contextOr(ctx, identity.UnavailableError{})
		}
		return logoutRow{}, nil, identity.ForbiddenError{}
	}
	row := logoutRow{TenantID: tenant, CallbackOrigin: origin}
	var version int64
	var digest, command, wire []byte
	if err := rows.Scan(&version, &digest, &command, &row.IssuedAt, &row.ExpiresAt, &wire); err != nil {
		clear(wire)
		return logoutRow{}, nil, identity.UnavailableError{}
	}
	keyVersion, valid := logoutKeyVersion(version)
	if rows.Next() || rows.Err() != nil || !valid {
		clear(wire)
		return logoutRow{}, nil, identity.UnavailableError{}
	}
	row.StateKeyVersion = keyVersion
	row.IssuedAt, row.ExpiresAt = row.IssuedAt.UTC(), row.ExpiresAt.UTC()
	row.StartCommandID, err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(command))
	want := logoutStateDigest(tenant, keys[row.StateKeyVersion], state)
	if err != nil || want == ([32]byte{}) || !hmac.Equal(digest, want[:]) {
		clear(wire)
		return logoutRow{}, nil, identity.ForbiddenError{}
	}
	row.StateDigest = want
	return row, wire, nil
}

type logoutCompletePhase struct {
	service   *LogoutService
	row       logoutRow
	bound     logoutBinding
	wire      []byte
	requested string
	terminal  string
}

func (*logoutCompletePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.OAuthLogoutCompleteDescriptor()
}

func (*logoutCompletePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OAuthLogoutCompleteOperation()}
}

func (p *logoutCompletePhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.OAuthLogoutCompleteOperation()}
}

func (p *logoutCompletePhase) binding() identity.CommandBinding {
	c, op := p.service.config(), p.registration().Operation
	return identity.CommandBinding{CommandID: p.bound.CompletionCommandID, TenantID: p.row.TenantID, UserID: p.bound.UserID,
		ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount, PolicyID: c.PolicyID,
		PolicyVersion: p.service.policyVersion(), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: p.bound.SessionID, CorrelationID: string(p.bound.CompletionCommandID)}
}

func (*logoutCompletePhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "oauth.logout.completed.v1", AfterVersion: 1}
}

func (p *logoutCompletePhase) command() (identity.Command, error) {
	if p.requested != logoutCompleteKind && p.requested != logoutErrorKind {
		return identity.Command{}, identity.ForbiddenError{}
	}
	digest := sha256.Sum256(p.wire)
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding(), Operation: p.registration().Operation, Fields: []identity.FeatureField{
		{Name: "oauth.logout.binding", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "oauth.logout.kind", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.requested}},
	}})
}

func (p *logoutCompletePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	want, err := p.command()
	if err != nil {
		return err
	}
	expected, _ := want.Feature()
	actual, ok := c.Feature()
	if !ok || actual.Binding != expected.Binding || actual.Operation != expected.Operation || !sameRPFields(actual.Fields, expected.Fields) ||
		plan.SubjectType != logoutSubject || plan.Feature == nil || *plan.Feature != p.registration() || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *logoutCompletePhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b, f, life := p.binding(), p.registration(), p.lifecycle()
	bldr, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "oauth-logout-complete-declaration", nil }})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	// This records custody settlement, not proof that the provider ended its
	// session. The row retains the provider's reported outcome.
	seed, err := bldr.Build(audit.RecordInput{Action: logoutCompleteAudit, OccurredAt: p.row.IssuedAt, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: logoutSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "retention.class": "standard",
			"aggregate.type": logoutSubject, "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, f.Operation, logoutSubject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: logoutSubject, Feature: &f, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: logoutCompleteAudit, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "standard",
			RetentionPolicyVersion: p.service.config().AuditRetentionPolicyVersion, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}},
	}, nil
}

// Lock the row before reading authoritative time, so waiting on another
// writer cannot extend the original deadline. The origin is part of the lock
// predicate: a wrong-origin completion consumes nothing.
func (p *logoutCompletePhase) completeSQL() string {
	table := p.service.table()
	return `WITH locked AS MATERIALIZED (
 SELECT tenant_id,state_key_version,state_digest,issued_at,expires_at
 FROM ` + table + ` WHERE (tenant_id,state_key_version,state_digest)=($1,$2,$3)
 AND start_command_id=$4 AND binding_envelope=$5 AND issued_at=$6 AND expires_at=$7 AND callback_origin=$8 AND completed_at IS NULL FOR UPDATE
), observed AS MATERIALIZED (
 SELECT locked.*,clock_timestamp() AS now FROM locked
)
UPDATE ` + table + ` t
 SET completed_at=o.now,completion_command_id=$9,
 completion_kind=CASE WHEN o.now>=o.expires_at THEN 'timeout' ELSE $10 END
 FROM observed o WHERE (t.tenant_id,t.state_key_version,t.state_digest)=(o.tenant_id,o.state_key_version,o.state_digest)
 AND o.now>=o.issued_at RETURNING t.completion_kind`
}

func (p *logoutCompletePhase) evidenceSQL() string {
	return `SELECT COALESCE(completion_kind,''),COALESCE(completion_command_id,''::bytea)
 FROM ` + p.service.table() + ` WHERE (tenant_id,state_key_version,state_digest)=($1,$2,$3)
 AND start_command_id=$4 AND binding_envelope=$5 AND issued_at=$6 AND expires_at=$7 AND callback_origin=$8`
}

func (p *logoutCompletePhase) rowArgs() []any {
	r := p.row
	return []any{string(r.TenantID), int64(r.StateKeyVersion), r.StateDigest[:], r.commandBytes(), p.wire, r.IssuedAt, r.ExpiresAt, r.CallbackOrigin}
}

func (p *logoutCompletePhase) ApplyFeature(ctx context.Context, work kernel.Work, _ identity.Command) (identity.FeatureReceipt, error) {
	b, f, life, err := work.FeatureScope(p)
	if err != nil || b != p.binding() || f != p.registration() || life != p.lifecycle() {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	completion, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	rows, err := work.Query(ctx, p.completeSQL(), append(p.rowArgs(), completion, p.requested)...)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	var kind string
	if err := rows.Scan(&kind); err != nil || rows.Next() || rows.Err() != nil || !p.validTerminal(kind) {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	p.terminal = kind
	return identity.FeatureReceipt{Operation: f.Operation, AfterVersion: 1}, nil
}

func (p *logoutCompletePhase) validTerminal(kind string) bool {
	return kind == p.requested || kind == logoutTimeoutKind
}

func (p *logoutCompletePhase) RecoverParticipant(ctx context.Context, work kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, life, err := work.FeatureScope(p)
	if err != nil || b != p.binding() || f != p.registration() || life != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := work.Query(ctx, p.evidenceSQL(), p.rowArgs()...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var kind string
	var command []byte
	if !rows.Next() || rows.Scan(&kind, &command) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if kind == "" && len(command) == 0 {
		return kernel.RecoveryNotCommitted, nil
	}
	if p.validTerminal(kind) && base64.RawURLEncoding.EncodeToString(command) == string(b.CommandID) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, identity.UnavailableError{}
}

var _ kernel.FeatureExecutionContributor = (*logoutCompletePhase)(nil)
