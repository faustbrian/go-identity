package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

const logoutIntentField = "oauth.logout.intent"
const logoutInputField = "oauth.logout.prepared"
const logoutPreparedWireLimit = 1 << 17
const logoutPreparedPlainLimit = 64 << 10
const logoutStartAudit = "identity.oauth.start_logout"

type logoutStartPhase struct {
	service           *LogoutService
	request           LogoutStartRequest
	browser           LogoutBrowser
	original          session.Session
	observed          session.GetResult
	session           session.SessionSpec
	csrfKey           session.CSRFKey
	historical        bool
	deniedPreparation bool
	// definite marks the preparation's current ForbiddenError as a definite
	// denial; any other ForbiddenError (a clock or integrity fault) stays the
	// kernel's redacted outage.
	definite    bool
	intent      [32]byte
	input       *logoutStartInput
	inputDigest [32]byte
}

// logoutStartInput is the coordinator's encrypted request preparation. Raw
// state is recoverable only here, for redelivery after a lost
// acknowledgement; the separately sealed callback binding never holds it.
type logoutStartInput struct {
	Command        rpStoredBinding
	Intent         [32]byte
	Provider       string
	ProfileVersion uint64
	FinalRedirect  string
	StartedAt      time.Time
	ValidUntil     time.Time
	Remote         *logoutRemote `json:",omitempty"`
}

type logoutRemote struct {
	Raw               [32]byte
	StateKeyVersion   uint32
	CompletionCommand identity.CommandID
	ExpiresAt         time.Time
	Wire              []byte
}

func (i logoutStartInput) binding() identity.CommandBinding {
	return identity.CommandBinding(i.Command)
}

func (r *logoutRemote) state() string {
	return base64.RawURLEncoding.EncodeToString(r.Raw[:])
}

func (p *logoutStartPhase) clear() {
	if p.input != nil && p.input.Remote != nil {
		clear(p.input.Remote.Raw[:])
		clear(p.input.Remote.Wire)
	}
}

func (*logoutStartPhase) DescriptorOperation() identity.FeatureOperation {
	return kernel.OAuthLogoutStartOperation()
}

func (*logoutStartPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.OAuthLogoutStartDescriptor()
}

func (p *logoutStartPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.DescriptorOperation()}
}

func (p *logoutStartPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.DescriptorOperation()}
}

func (p *logoutStartPhase) binding(id identity.CommandID) identity.CommandBinding {
	b, op := p.session, p.DescriptorOperation()
	return identity.CommandBinding{CommandID: id, TenantID: b.TenantID, UserID: b.UserID,
		ActorID: identity.ActorID(b.UserID), ActorKind: p.scope().ActorKind, PolicyID: p.service.config().PolicyID,
		PolicyVersion: p.service.policyVersion(), OperationID: op.OperationID, SchemaID: op.SchemaID,
		SchemaVersion: op.SchemaVersion, RecordID: b.SessionID, CorrelationID: string(id)}
}

// selected returns the configured provider. Its authority over this session
// is the session's own linked credential, checked separately; the request's
// provider ID only selects which link must exist.
func (p *logoutStartPhase) selected() (oauth.ProviderProfile, error) {
	profile, ok := p.service.profiles[p.request.ProviderID]
	if !ok || p.session.Authentication.CredentialID == "" {
		return oauth.ProviderProfile{}, identity.ForbiddenError{}
	}
	return profile, nil
}

// current reports whether the provider still has the profile version that
// issued the session. A re-profiled provider still revokes locally, but its
// new endpoint never receives state bound to the old profile.
func (p *logoutStartPhase) current(profile oauth.ProviderProfile) bool {
	return profile.Version == p.session.Authentication.ProofVersion
}

func (p *logoutStartPhase) requestIntent() (identity.RequestIntent, error) {
	source, err := sessionpg.OriginalSessionFields(p.original)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	frame, err := json.Marshal(struct {
		Source                        []identity.FeatureField
		Provider, FinalTarget, Origin string
	}{source, p.request.ProviderID, p.request.FinalRedirect, p.browser.Origin})
	defer clear(frame)
	if err != nil {
		return identity.RequestIntent{}, identity.UnavailableError{}
	}
	p.intent = sha256.Sum256(frame)
	return identity.NewRequestIntent([]identity.FeatureField{{Name: logoutIntentField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.intent[:]}}})
}

func (p *logoutStartPhase) keyAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	s := p.service
	if k.Feature != p.registration() || k.Scope != p.scope() || k.Namespace != s.requestKeys.Namespace ||
		k.PolicyVersion != s.policyVersion() || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 ||
		p.binding(k.Admission.CommandID).ValidateFor(p.DescriptorOperation()) != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(rpStoredKey(k))
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-rp-logout-request-v1", "request": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// The session's provider credential must be linked to an account of the
// selected provider and issuer. A provider path cannot choose another
// provider, even for a user who also holds that provider's account.
const logoutLinkedAccountSQL = `SELECT a.issuer FROM identity.account_credentials m
 JOIN identity.accounts a ON (a.tenant_id,a.user_id,a.account_id)=(m.tenant_id,m.user_id,m.account_id)
 WHERE m.tenant_id=$1 AND m.credential_id=$2 AND m.user_id=$3 AND a.linked AND a.provider=$4 AND a.issuer=$5 LIMIT 2`

func (p *logoutStartPhase) linkedArgs(profile oauth.ProviderProfile) []any {
	return []any{string(p.session.TenantID), p.session.Authentication.CredentialID, string(p.session.UserID), profile.ID, profile.Issuer}
}

func readLogoutLinkedAccount(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}) error {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var issuer string
	if err := rows.Scan(&issuer); err != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *logoutStartPhase) readLinked(ctx context.Context, profile oauth.ProviderProfile) error {
	rows, err := p.service.pool.Raw().Query(ctx, logoutLinkedAccountSQL, p.linkedArgs(profile)...)
	if err != nil {
		return err
	}
	return readLogoutLinkedAccount(rows)
}

func (p *logoutStartPhase) requireLinked(ctx context.Context, work kernel.Work) error {
	profile, err := p.selected()
	if err != nil || p.input == nil || p.input.Provider != profile.ID || p.input.ProfileVersion != profile.Version {
		return identity.ForbiddenError{}
	}
	if err := work.RequireOAuthLogoutStartScope(ctx, p, p.session.TenantID, p.session.UserID, p.session.SessionID, p.session.Version); err != nil {
		return err
	}
	rows, err := work.Query(ctx, logoutLinkedAccountSQL+" FOR SHARE OF m,a", p.linkedArgs(profile)...)
	if err != nil {
		return err
	}
	return readLogoutLinkedAccount(rows)
}

// enabled reports whether the provider may send the browser to its
// end-session endpoint now. A disabled or re-profiled provider is local-only.
func (s *LogoutService) enabled(ctx context.Context, tenant identity.TenantID, profile oauth.ProviderProfile) (bool, error) {
	if profile.EndSessionEndpoint == "" {
		return false, nil
	}
	authority := s.config().ProviderAuthority
	if authority == nil {
		return true, nil
	}
	state, err := authority.Current(ctx, ProviderAuthorityKey{TenantID: tenant, ProviderID: profile.ID})
	var forbidden identity.ForbiddenError
	if errors.As(err, &forbidden) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return state.Enabled && state.ProfileVersion == profile.Version, nil
}

func (p *logoutStartPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, request identity.RequestIntent) (wire []byte, err error) {
	p.definite = false
	defer func() {
		var denied identity.ForbiddenError
		p.deniedPreparation = p.definite && errors.As(err, &denied)
	}()
	aad, err := p.keyAAD(k)
	if err != nil {
		return nil, err
	}
	fields, ok := request.Fields()
	if !ok || len(fields) != 1 || fields[0].Name != logoutIntentField || fields[0].Value.Kind != identity.FeatureBytes || !bytes.Equal(fields[0].Value.Bytes, p.intent[:]) || p.historical {
		return nil, identity.ForbiddenError{}
	}
	profile, err := p.selected()
	if err != nil {
		// An unconfigured provider or a session without a provider credential.
		p.definite = true
		return nil, err
	}
	if err := p.readLinked(ctx, profile); err != nil {
		// No current link between the session and this provider.
		p.definite = errors.As(err, new(identity.ForbiddenError))
		return nil, err
	}
	remote := false
	if p.current(profile) {
		if remote, err = p.service.enabled(ctx, p.session.TenantID, profile); err != nil {
			return nil, err
		}
	}
	now := p.service.config().Session.Validation.Clock.Now().UTC().Truncate(time.Microsecond)
	until := p.observed.ValidUntil().UTC().Truncate(time.Microsecond)
	if !logoutTime(now) {
		// A clock outside the native range is an integrity fault.
		return nil, identity.ForbiddenError{}
	}
	if p.observed.ValidateAt(now) != nil || !now.Before(until) {
		// The admitted session expired or became invalid before preparation.
		p.definite = true
		return nil, identity.ForbiddenError{}
	}
	i := logoutStartInput{Command: rpStoredBinding(p.binding(k.Admission.CommandID)), Intent: p.intent, Provider: profile.ID,
		ProfileVersion: profile.Version, FinalRedirect: p.request.FinalRedirect, StartedAt: now, ValidUntil: until}
	if remote {
		err = p.prepareRemote(ctx, &i, profile)
		defer clear(i.Remote.Raw[:])
		if err != nil {
			return nil, err
		}
	}
	frame, err := json.Marshal(i)
	defer clear(frame)
	if err != nil || len(frame) > logoutPreparedPlainLimit {
		return nil, identity.UnavailableError{}
	}
	return p.service.envelope.sealFrame(ctx, aad, frame, logoutPreparedWireLimit)
}

func (p *logoutStartPhase) prepareRemote(ctx context.Context, i *logoutStartInput, profile oauth.ProviderProfile) error {
	c := p.service.config()
	i.Remote = &logoutRemote{StateKeyVersion: c.CurrentStateKeyVersion, ExpiresAt: i.StartedAt.Add(c.StateLifetime)}
	if _, err := rand.Read(i.Remote.Raw[:]); err != nil || i.Remote.Raw == ([32]byte{}) {
		return identity.UnavailableError{}
	}
	completed, err := identity.NewCommandID()
	if err != nil {
		return identity.UnavailableError{}
	}
	i.Remote.CompletionCommand = completed
	i.Remote.Wire, err = p.service.envelope.seal(ctx, p.row(*i), p.remoteBinding(*i, profile))
	return err
}

func (p *logoutStartPhase) row(i logoutStartInput) logoutRow {
	c, b := p.service.config(), i.binding()
	return logoutRow{TenantID: b.TenantID, StartCommandID: b.CommandID, StateKeyVersion: i.Remote.StateKeyVersion,
		StateDigest:    logoutStateDigest(b.TenantID, c.StateKeys[i.Remote.StateKeyVersion], i.Remote.state()),
		CallbackOrigin: c.Origin, IssuedAt: i.StartedAt, ExpiresAt: i.Remote.ExpiresAt}
}

func (p *logoutStartPhase) remoteBinding(i logoutStartInput, profile oauth.ProviderProfile) logoutBinding {
	s := p.session
	return logoutBinding{UserID: s.UserID, SessionID: s.SessionID, SessionVersion: s.Version, CompletionCommandID: i.Remote.CompletionCommand,
		Profile: profile, CallbackURI: p.service.config().CallbackURI, FinalRedirect: i.FinalRedirect}
}

func sameLogoutBinding(a, b logoutBinding) bool {
	left, err := json.Marshal(a)
	defer clear(left)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	defer clear(right)
	return err == nil && bytes.Equal(left, right)
}

func (p *logoutStartPhase) RestoreRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	aad, err := p.keyAAD(k)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	frame, err := p.service.envelope.openFrame(ctx, aad, wire, logoutPreparedWireLimit, logoutPreparedPlainLimit)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	defer clear(frame)
	var input logoutStartInput
	if json.Unmarshal(frame, &input) != nil || input.binding() != p.binding(k.Admission.CommandID) || input.Intent != p.intent ||
		input.FinalRedirect != p.request.FinalRedirect || !logoutTime(input.StartedAt) || !logoutTime(input.ValidUntil) ||
		!input.ValidUntil.After(input.StartedAt) || input.ValidUntil.After(input.StartedAt.Add(20*time.Second)) {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	canonical, err := json.Marshal(input)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, frame) {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	profile, err := p.selected()
	if err != nil || input.Provider != profile.ID || input.ProfileVersion != profile.Version || (input.Remote != nil && (profile.EndSessionEndpoint == "" || !p.current(profile))) {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if input.Remote != nil {
		if p.service.config().StateKeys[input.Remote.StateKeyVersion] == ([32]byte{}) {
			return identity.CommandBinding{}, identity.ForbiddenError{}
		}
		bound, err := p.service.envelope.open(ctx, p.row(input), input.Remote.Wire)
		if err != nil || !sameLogoutBinding(bound, p.remoteBinding(input, profile)) {
			return identity.CommandBinding{}, identity.ForbiddenError{}
		}
	}
	p.clear()
	p.input, p.inputDigest = &input, sha256.Sum256(frame)
	return input.binding(), nil
}

func (p *logoutStartPhase) mapped() (identity.Command, error) {
	if p.input == nil || p.inputDigest == ([32]byte{}) {
		return identity.Command{}, identity.ForbiddenError{}
	}
	fields, err := sessionpg.OAuthLogoutFields(p.original, p.input.ValidUntil)
	if err != nil {
		return identity.Command{}, err
	}
	fields = append(fields, identity.FeatureField{Name: logoutInputField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.inputDigest[:]}})
	return identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.input.binding(), Operation: p.DescriptorOperation(), Fields: fields}, p.browser.Session)
}

func (p *logoutStartPhase) lifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: p.session.Version, AfterVersion: p.session.Version + 1}
}

func (p *logoutStartPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	want, err := p.mapped()
	if err != nil || p.historical {
		return identity.ForbiddenError{}
	}
	wantSpec, _ := want.Feature()
	actual, ok := c.Feature()
	cookie, carried := c.SessionToken()
	if !ok || !carried || cookie != p.browser.Session || actual.Binding != wantSpec.Binding || actual.Operation != wantSpec.Operation ||
		!sameRPFields(actual.Fields, wantSpec.Fields) {
		return identity.ForbiddenError{}
	}
	if plan.SubjectType != "session" || plan.Feature == nil || *plan.Feature != p.registration() || plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *logoutStartPhase) plan(registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	b := p.input.binding()
	life, f := p.lifecycle(), p.registration()
	const subject = "session"
	bldr, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "oauth-logout-declaration", nil }})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := bldr.Build(audit.RecordInput{Action: logoutStartAudit, OccurredAt: p.input.StartedAt, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "retention.class": "standard",
			"aggregate.type": subject, "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10)},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, f.Operation, subject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: subject, Feature: &f, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: logoutStartAudit, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "standard",
			RetentionPolicyVersion: p.service.config().AuditRetentionPolicyVersion, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}},
	}, nil
}

func (p *logoutStartPhase) execute(ctx context.Context, c *kernel.Coordinator, registry *kernel.ContributorRegistry) (identity.CommandResult, error) {
	command, err := p.mapped()
	if err != nil {
		return identity.CommandResult{}, err
	}
	declaration, err := p.plan(registry)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return executeLogoutCommand(ctx, c, p.input.binding(), command, declaration)
}

func executeLogoutCommand(ctx context.Context, c *kernel.Coordinator, b identity.CommandBinding, command identity.Command, declaration kernel.CommandPlan) (identity.CommandResult, error) {
	plan, err := c.PrepareCommandPlan(b, command, declaration)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, existing, err := c.ReserveCommand(ctx, b, command, plan)
	// A new reservation also has an in-progress receipt; only the nonzero
	// handle distinguishes ownership from an observed busy command.
	if err != nil || reservation == (kernel.Reservation{}) {
		return existing, err
	}
	work, err := c.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- best-effort cleanup; a no-op after Commit or an explicit Abort.
	defer c.Abort(work, identity.UnavailableError{})
	result, err := c.ApplyFeature(ctx, work, command)
	if err != nil {
		return c.Abort(work, err)
	}
	return c.Commit(work, result)
}

func (s *LogoutService) table() string {
	return rpQuotedSchema(s.config().Schema) + ".logout_transactions"
}

func (r logoutRow) commandBytes() []byte {
	// The request codec validated the canonical native command ID.
	raw, _ := base64.RawURLEncoding.DecodeString(string(r.StartCommandID))
	return raw
}

func (p *logoutStartPhase) ApplyFeature(ctx context.Context, work kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	// The session owner locks directory and credential/account rows before
	// this owner reads the account; the reverse order would conflict.
	receipt, err := p.service.effect.Apply(ctx, work, p, command, p.browser.CSRF, p.csrfKey)
	if err != nil {
		return receipt, err
	}
	if err = p.requireLinked(ctx, work); err != nil || p.input.Remote == nil {
		return receipt, err
	}
	row := p.row(*p.input)
	n, err := work.Exec(ctx, `INSERT INTO `+p.service.table()+`
 (tenant_id,state_key_version,state_digest,start_command_id,callback_origin,issued_at,expires_at,binding_envelope)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, string(row.TenantID), int64(row.StateKeyVersion), row.StateDigest[:], row.commandBytes(), row.CallbackOrigin, row.IssuedAt, row.ExpiresAt, p.input.Remote.Wire)
	if err != nil || n != 1 {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	return receipt, nil
}

func (p *logoutStartPhase) CheckFeatureCommit(ctx context.Context, work kernel.Work, command identity.Command) error {
	if err := p.requireLinked(ctx, work); err != nil {
		return err
	}
	return p.service.effect.Check(ctx, work, p, command)
}

func (p *logoutStartPhase) byStartSQL() string {
	return `SELECT state_key_version,state_digest,callback_origin,issued_at,expires_at,binding_envelope,
 (completed_at IS NULL AND clock_timestamp() < expires_at)
 FROM ` + p.service.table() + ` WHERE tenant_id=$1 AND start_command_id=$2`
}

func (p *logoutStartPhase) checkedRow(scan interface{ Scan(...any) error }) (bool, error) {
	row := p.row(*p.input)
	var version int64
	var digest, wire []byte
	var stored logoutRow
	var pending bool
	if err := scan.Scan(&version, &digest, &stored.CallbackOrigin, &stored.IssuedAt, &stored.ExpiresAt, &wire, &pending); err != nil {
		return false, err
	}
	defer clear(wire)
	if version != int64(row.StateKeyVersion) || !bytes.Equal(digest, row.StateDigest[:]) || !bytes.Equal(wire, p.input.Remote.Wire) ||
		stored.CallbackOrigin != row.CallbackOrigin || !row.IssuedAt.Equal(stored.IssuedAt) || !row.ExpiresAt.Equal(stored.ExpiresAt) {
		return false, identity.UnavailableError{}
	}
	return pending, nil
}

func (p *logoutStartPhase) RecoverParticipant(ctx context.Context, work kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p.input == nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	local, err := p.service.effect.Recover(ctx, work, p, p.original)
	if err != nil || p.input.Remote == nil || local == kernel.RecoveryUnknown {
		return local, err
	}
	row := p.row(*p.input)
	rows, err := work.Query(ctx, p.byStartSQL(), string(row.TenantID), row.commandBytes())
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() == nil && local == kernel.RecoveryNotCommitted {
			return local, nil
		}
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if _, err := p.checkedRow(rows); err != nil || rows.Next() || rows.Err() != nil || local != kernel.RecoveryCommitted {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return local, nil
}

// disclose renders the provider redirect only for a committed, pending,
// unexpired transaction whose provider is still enabled with the same
// profile. Every other committed start is local-only; the local session is
// revoked either way.
func (p *logoutStartPhase) disclose(ctx context.Context, result identity.CommandResult) (LogoutResult, error) {
	local := LogoutResult{Outcome: LogoutLocalOnly, Result: result}
	if p.input.Remote == nil {
		return local, nil
	}
	row := p.row(*p.input)
	pending, err := p.checkedRow(p.service.pool.Raw().QueryRow(ctx, p.byStartSQL(), string(row.TenantID), row.commandBytes()))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LogoutResult{Outcome: LogoutUnknownReconciliation, Result: result}, nil
		}
		return LogoutResult{}, err
	}
	profile, err := p.selected()
	if !pending || err != nil || profile.Version != p.input.ProfileVersion || !p.current(profile) || !p.service.config().Session.Validation.Clock.Now().Before(row.ExpiresAt) {
		return local, nil
	}
	enabled, err := p.service.enabled(ctx, row.TenantID, profile)
	if err != nil {
		return LogoutResult{}, err
	}
	if !enabled {
		return local, nil
	}
	target, err := oauth.OIDCLogout(ctx, profile, p.input.Remote.state(), p.service.config().CallbackURI)
	if err != nil {
		return LogoutResult{}, err
	}
	return LogoutResult{Outcome: LogoutProviderRedirect, Result: result, redirect: target.URL()}, nil
}

var _ kernel.FeatureExecutionContributor = (*logoutStartPhase)(nil)
