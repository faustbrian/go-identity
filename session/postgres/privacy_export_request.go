package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

const privacyExportIntakeAction = "identity.privacy-export.request"

// PrivacyExportRequestPreparerConfig selects the ordinary password-cookie
// profile and exact server-owned export policy. Service must use the existing
// native PrivacyExportUnitOfWork and the same policy/proof trust configuration.
// Projections declare existing owners, never caller cuts or raw-data callbacks.
// Dependencies are borrowed, concurrency-safe and must outlive requests.
type PrivacyExportRequestPreparerConfig struct {
	Source        SessionServiceConfig
	Authorization authorization.Service
	Service       *identity.PrivacyExportService
	Coordinator   *kernel.Coordinator
	Owner         *kernel.PrivacyExportUnitOfWork
	PolicyID      string
	PolicyVersion uint64
	Origin        string
	CSRF          session.CSRFKey
	MaximumBytes  uint64
	ArtifactTTL   time.Duration
	Projections   []identity.PrivacyExportProjectionSpecV1
}

func (PrivacyExportRequestPreparerConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportRequestPreparerConfig(redacted)"))
}

func (PrivacyExportRequestPreparerConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyExportRequestPreparer authenticates and freezes the exact subject,
// session, native versions, policy and original idempotency key before asking
// the existing password owner for its purpose-bound child proof. It starts no
// worker and creates no parallel request journal or issuance authority.
type PrivacyExportRequestPreparer struct {
	source *session.SessionService
	domain *kernel.Repository
	config PrivacyExportRequestPreparerConfig
}

func (*PrivacyExportRequestPreparer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportRequestPreparer(redacted)"))
}

// NewPrivacyExportRequestPreparer freezes a complete native intake profile
// without IO. Apply the existing native session, authority and privacy schema
// first. Cookies alone never mint an export proof or admit a queued export.
func NewPrivacyExportRequestPreparer(pool *database.Pool, config PrivacyExportRequestPreparerConfig) (*PrivacyExportRequestPreparer, error) {
	if nilIssueDependency(config.Authorization) || config.Service == nil || config.Coordinator == nil || config.Owner == nil || nilIssueDependency(config.Source.Validation.Clock) ||
		!scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.CSRF.Version() == 0 ||
		config.Source.Profile.AuthenticationMethod != "password" || config.Source.Profile.CredentialKind != identity.CredentialPassword || config.Source.Profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(config.Origin, config.Source.Validation.Audience, session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	config.Projections = slices.Clone(config.Projections)
	probe := identity.PrivacyExportRequestCommand{Binding: identity.CommandBinding{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", UserID: "AwMDAwMDAwMDAwMDAwMDAw", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectUser,
		OperationID: privacyExportIntakeAction, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion,
		SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: "profile"},
		ExpectedIdentityVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, SessionID: "profile", SessionVersion: 1,
		MaximumBytes: config.MaximumBytes, ArtifactTTL: config.ArtifactTTL, Projections: config.Projections}
	if _, err := identity.PrivacyExportIntentDigest(probe); err != nil {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.Source.Repository.MaximumDuration})
	if err != nil {
		return nil, err
	}
	return &PrivacyExportRequestPreparer{source: source, domain: domain, config: config}, nil
}

// MatchesBrowser checks startup composition only, never request authority.
func (p *PrivacyExportRequestPreparer) MatchesBrowser(origin string) bool {
	return p != nil && p.source != nil && p.config.Origin == origin
}

// PrivacyExportIntakeRequest carries only the original cookie, stored
// synchronizer, origin, keyed command identity and supported scope/format.
// TenantID is trusted transport routing; no subject/session/version/cut is
// selectable. The sole scope is "subject" and format is portable JSON v1.
type PrivacyExportIntakeRequest struct {
	Source                session.GetRequest
	CSRF                  session.CSRFToken
	Origin                string
	Key                   identity.IdempotencyKey
	Scope, ArtifactFormat string
}

func (PrivacyExportIntakeRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportIntakeRequest(redacted)"))
}

func (PrivacyExportIntakeRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyExportPreparedRequest is an in-process frozen native preparation,
// not authentication, proof custody or durable acceptance. Only Prepare can
// construct it. Copies preserve the original intent and cannot refresh it.
type PrivacyExportPreparedRequest struct {
	owner    *PrivacyExportRequestPreparer
	intent   identity.PrivacyExportRequestCommand
	caller   authorization.DecisionContext
	request  PrivacyExportIntakeRequest
	observed session.SessionSpec
	replay   bool
}

func (PrivacyExportPreparedRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportPreparedRequest(redacted)"))
}

func (PrivacyExportPreparedRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// IntentForReauthentication returns a copy solely for the existing password
// owner's VerifyPrivacyExport ceremony. This unsigned projection cannot admit
// an export; Request additionally needs original proof and current session.
func (r PrivacyExportPreparedRequest) IntentForReauthentication() (identity.PrivacyExportRequestCommand, error) {
	if r.owner == nil || r.replay {
		return identity.PrivacyExportRequestCommand{}, session.ErrInvalidInput
	}
	intent := r.intent
	intent.Projections = slices.Clone(intent.Projections)
	return intent, nil
}

// RequiresReauthentication is false for an authenticated original committed
// replay. Request then uses existing recovery and must receive no new proof.
// Zero is not a usable preparation and also returns false.
func (r PrivacyExportPreparedRequest) RequiresReauthentication() bool {
	return r.owner != nil && !r.replay
}

// Prepare checks native current source, exact origin, stored CSRF, freshness
// and policy before observing current versions. It does not issue a capability,
// capture cuts, reserve the command or return a job. Pass the original keyed
// command ID on every retry; do not generate a replacement on unknown outcome.
func (p *PrivacyExportRequestPreparer) Prepare(ctx context.Context, req PrivacyExportIntakeRequest) (out PrivacyExportPreparedRequest, err error) {
	return p.prepare(ctx, req, nil)
}

// PrepareAdmitted applies the existing trusted per-subject abuse admission
// after native session/policy checks and before key mapping or preparation.
func (p *PrivacyExportRequestPreparer) PrepareAdmitted(ctx context.Context, req PrivacyExportIntakeRequest, admit func(context.Context, identity.TenantID, identity.UserID) error) (PrivacyExportPreparedRequest, error) {
	if admit == nil {
		return PrivacyExportPreparedRequest{}, session.ErrInvalidInput
	}
	return p.prepare(ctx, req, admit)
}

func (p *PrivacyExportRequestPreparer) prepare(ctx context.Context, req PrivacyExportIntakeRequest, admit func(context.Context, identity.TenantID, identity.UserID) error) (out PrivacyExportPreparedRequest, err error) {
	defer func() {
		if recover() != nil {
			out, err = PrivacyExportPreparedRequest{}, session.ErrUnavailable
		}
	}()
	if p == nil || p.source == nil || p.domain == nil || ctx == nil || !p.MatchesBrowser(req.Origin) || !validPrivacyExportIntake(req) {
		return out, session.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.Source.Validation.MaximumDuration)
	defer cancel()
	observed, err := p.observe(ctx, req)
	if err != nil {
		return out, err
	}
	spec, err := observed.Session.Bindings()
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	caller := p.caller("privacy-request-admission", spec)
	if err := (&IssueExecutor{authorize: p.config.Authorization, clock: p.config.Source.Validation.Clock}).allow(ctx, caller); err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, spec.TenantID, spec.UserID); err != nil {
			return out, err
		}
	}
	key, err := p.resolveKey(ctx, req, spec, caller)
	if err != nil {
		return out, err
	}
	binding := p.binding(key.CommandID, spec)
	original, found, err := p.config.Owner.RestorePrivacyExportRequest(ctx, binding, spec.SessionID, spec.Version)
	if err != nil {
		return out, err
	}
	if found {
		return PrivacyExportPreparedRequest{owner: p, intent: original, caller: p.caller(key.CommandID, spec), request: req, observed: spec, replay: true}, nil
	}
	current, err := p.domain.PrivacyExportRequestState(ctx, spec.TenantID, spec.UserID)
	if err != nil {
		return out, err
	}
	intent, caller, err := p.intent(req, key.CommandID, observed.Session, current)
	if err != nil {
		return out, err
	}
	if err := requireFreshPrivacyDownloadSession(observed, p.config.Source.Validation.Clock.Now()); err != nil {
		return out, err
	}
	return PrivacyExportPreparedRequest{owner: p, intent: intent, caller: caller, request: req, observed: spec}, nil
}

// Request accepts only this owner's original preparation and the existing
// password owner's opaque one-use child. It rechecks original source and CSRF,
// then delegates authorization, proof trust, atomic admission, idempotency and
// receipt validation to the existing root service and native UnitOfWork.
func (p *PrivacyExportRequestPreparer) Request(ctx context.Context, prepared PrivacyExportPreparedRequest, proof capability.Proof) (out identity.PrivacyExportResult, err error) {
	out.CommitOutcome = identity.CommitOutcomeNotCommitted
	defer func() {
		if recover() != nil {
			out.ExportID, out.Status = "", ""
			err = identity.UnavailableError{}
			if out.CommitOutcome == identity.CommitOutcomeUnknown {
				err = identity.UnknownCommitError{CommandID: out.CommandID}
			}
		}
	}()
	if p == nil || p.source == nil || p.config.Service == nil || ctx == nil || prepared.owner != p || prepared.intent.Binding.CommandID == "" {
		return out, session.ErrInvalidInput
	}
	// This preparation may already have reached the same durable command on an
	// earlier attempt. A later source/disclosure failure cannot attest rollback.
	out.CommandID, out.CommitOutcome = prepared.intent.Binding.CommandID, identity.CommitOutcomeUnknown
	ctx, cancel := context.WithTimeout(ctx, p.config.Source.Validation.MaximumDuration)
	defer cancel()
	current, err := p.observe(ctx, prepared.request)
	if err != nil {
		return out, err
	}
	if !samePrivacyExportStatusSession(prepared.observed, current.Session) {
		return out, identity.ForbiddenError{}
	}
	intent := prepared.intent
	intent.Projections = slices.Clone(intent.Projections)
	if prepared.replay {
		result, callErr := p.config.Service.Recover(ctx, identity.PrivacyExportRecoveryRequest{Intent: intent, ActorScope: prepared.caller.Clone()})
		return scopePrivacyExportRequestResult(out.CommandID, result, callErr)
	}
	result, callErr := p.config.Service.Request(ctx, identity.PrivacyExportRequest{Intent: intent, Proof: proof, ActorScope: prepared.caller.Clone()})
	if result.CommitOutcome != identity.CommitOutcomeNotCommitted {
		return scopePrivacyExportRequestResult(out.CommandID, result, callErr)
	}
	var rollback identity.NotCommittedError
	if errors.As(callErr, &rollback) && rollback.CommandID == out.CommandID && result.CommandID == out.CommandID {
		return scopePrivacyExportRequestResult(out.CommandID, result, callErr)
	}
	// The root request service also uses NotCommitted before reaching its
	// durable owner. An expired proof or current policy refusal cannot undo an
	// earlier attempt of this same preparation. Only exact current-authorized
	// history may settle that original outcome; recovery never reuses proof.
	result, callErr = p.config.Service.Recover(ctx, identity.PrivacyExportRecoveryRequest{Intent: intent, ActorScope: prepared.caller.Clone()})
	return scopePrivacyExportRequestResult(out.CommandID, result, callErr)
}

func scopePrivacyExportRequestResult(original identity.CommandID, result identity.PrivacyExportResult, err error) (identity.PrivacyExportResult, error) {
	if result.CommandID != "" && result.CommandID != original {
		return identity.PrivacyExportResult{CommandID: original, CommitOutcome: identity.CommitOutcomeUnknown}, identity.UnavailableError{}
	}
	result.CommandID = original
	if result.CommitOutcome == identity.CommitOutcomeInvalid {
		result.CommitOutcome = identity.CommitOutcomeUnknown
		result.ExportID, result.Status = "", ""
		return result, identity.UnknownCommitError{CommandID: original}
	}
	if err != nil {
		result.ExportID, result.Status = "", ""
	}
	return result, err
}

func validPrivacyExportIntake(req PrivacyExportIntakeRequest) bool {
	_, err := req.Key.Digest([32]byte{1})
	return err == nil && req.Scope == "subject" && req.ArtifactFormat == "identity-portable-json-v1" && req.Source.Credential.Kind() == session.CredentialCookie
}

func (p *PrivacyExportRequestPreparer) observe(ctx context.Context, req PrivacyExportIntakeRequest) (session.GetResult, error) {
	observed, err := p.source.Get(ctx, req.Source)
	if err != nil {
		return session.GetResult{}, err
	}
	if !observed.Authenticated {
		return session.GetResult{}, session.ErrUnauthenticated
	}
	if err := requireFreshPrivacyDownloadSession(observed, p.config.Source.Validation.Clock.Now()); err != nil {
		return session.GetResult{}, err
	}
	spec, err := observed.Session.Bindings()
	if err != nil || spec.TenantID != req.Source.TenantID || observed.Session.CSRFState().Check(
		session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, req.CSRF, p.config.CSRF) != nil {
		return session.GetResult{}, identity.ForbiddenError{}
	}
	return observed, nil
}

func (p *PrivacyExportRequestPreparer) caller(id identity.CommandID, spec session.SessionSpec) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.config.PolicyVersion), CorrelationID: string(id), Request: authorization.Request{
		Tenant: authorization.TenantID(spec.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(spec.UserID), Kind: authorization.SubjectUser},
		Action: privacyExportIntakeAction, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(spec.UserID)},
	}}
}

func (p *PrivacyExportRequestPreparer) intent(req PrivacyExportIntakeRequest, id identity.CommandID, record session.Session, current kernel.PrivacyExportRequestState) (identity.PrivacyExportRequestCommand, authorization.DecisionContext, error) {
	zero := identity.PrivacyExportRequestCommand{}
	_, keyErr := identity.ParseCommandID(string(id))
	if p == nil || keyErr != nil || req.Scope != "subject" || req.ArtifactFormat != "identity-portable-json-v1" {
		return zero, authorization.DecisionContext{}, session.ErrInvalidInput
	}
	spec, err := record.Bindings()
	if err != nil {
		return zero, authorization.DecisionContext{}, identity.ForbiddenError{}
	}
	authority, err := spec.Authority.Bindings()
	if err != nil || current.AuthorityVersion != authority.User.Version {
		return zero, authorization.DecisionContext{}, identity.ForbiddenError{}
	}
	c := identity.PrivacyExportRequestCommand{Binding: p.binding(id, spec),
		ExpectedIdentityVersion: current.IdentityVersion, ExpectedAuthorityVersion: current.AuthorityVersion, ExpectedPrivacyEpoch: current.PrivacyEpoch,
		SessionID: spec.SessionID, SessionVersion: spec.Version, MaximumBytes: p.config.MaximumBytes, ArtifactTTL: p.config.ArtifactTTL,
		Projections: slices.Clone(p.config.Projections)}
	if _, _, _, err := privacySessionBindings(PrivacyExportAdmissionConfig(p.config.Source.Profile), record, c); err != nil {
		return zero, authorization.DecisionContext{}, err
	}
	if _, err := identity.PrivacyExportIntentDigest(c); err != nil {
		return zero, authorization.DecisionContext{}, err
	}
	return c, p.caller(id, spec), nil
}

func (p *PrivacyExportRequestPreparer) binding(id identity.CommandID, spec session.SessionSpec) identity.CommandBinding {
	return identity.CommandBinding{CommandID: id, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser,
		OperationID: privacyExportIntakeAction, PolicyID: p.config.PolicyID, PolicyVersion: p.config.PolicyVersion,
		SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: string(id)}
}

func (p *PrivacyExportRequestPreparer) resolveKey(ctx context.Context, req PrivacyExportIntakeRequest, spec session.SessionSpec, caller authorization.DecisionContext) (kernel.RequestKeyAdmission, error) {
	fields := []identity.FeatureField{
		transferTextField("privacy-request.scope", req.Scope), transferTextField("privacy-request.format", req.ArtifactFormat),
		transferTextField("privacy-request.origin", p.config.Origin), transferTextField("privacy-request.session", spec.SessionID),
		{Name: "privacy-request.session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.Version}},
		transferTextField("privacy-request.schema", "identity-privacy-export"),
		transferTextField("privacy-request.policy", p.config.PolicyID),
		{Name: "privacy-request.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.config.PolicyVersion}},
		{Name: "privacy-request.maximum-bytes", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.config.MaximumBytes}},
		{Name: "privacy-request.artifact-ttl-seconds", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(p.config.ArtifactTTL / time.Second)}}, // #nosec G115 -- the artifact TTL is validated to 15m..7 days by the construction probe.
	}
	for i, projection := range p.config.Projections {
		fields = append(fields, transferTextField(fmt.Sprintf("privacy-projection.p%d-owner", i), projection.ContributorID),
			transferTextField(fmt.Sprintf("privacy-projection.p%d-profile", i), string(projection.ProjectionID)))
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return kernel.RequestKeyAdmission{}, err
	}
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(privacyExportIntakeAction)}
	return p.config.Coordinator.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: identity.ActorID(spec.UserID),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: privacyExportIntakeAction}, req.Key, intent, caller)
}
