package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

var _ apikey.ExpiredDeleter = (*Service)(nil)

const expiryBatchAudit = "identity.api_key.delete_expired"
const expiryBatchSubject = "api_key_expiry_batch"

func deleteExpiredOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.delete-expired", SchemaID: "apikey-delete-expired-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type expiryPhase struct {
	service *Service
	// retainedInstalled records whether the Work holds an installed retained
	// row, so retained keys in the shared configuration decode historically.
	retainedInstalled bool
	request           expiryPageRequest
	bearer            auth.BearerCredential
	cookie            *expiryCookieAdmission
	observed          session.GetResult
	status            identity.UserStatusRecord
	profiles          []apikey.Configuration
	authorities       []apikey.ConfigurationAuthorityBinding
	started           time.Time
	verified          time.Time
	until             time.Time
	position          expiryPosition
	intent            identity.RequestIntent
	binding           identity.CommandBinding
	command           identity.Command
	coordinator       *kernel.Coordinator
	registry          *kernel.ContributorRegistry
	changed           map[string]bool
}

// DeleteExpired performs one tenant-wide administrator page through the native
// coordinator. It does not impersonate key owners or reuse self-only Revoke.
// A page processes at most Limit records and reads at most one continuation
// probe from ordered keyset results supported by existing indexes. Expiry is already
// denied by verification; this operation only retains terminal deny-all
// tombstones and the original safe batch result.
func (s *Service) DeleteExpired(ctx context.Context, r apikey.DeleteExpiredRequest) (out apikey.DeleteExpiredResult, err error) {
	if s == nil || s.config == nil || ctx == nil || r.Validate() != nil || s.organizationID != "" {
		return out, apikey.ErrInvalid
	}
	return s.deleteExpired(ctx, func(ctx context.Context) (*expiryPhase, error) {
		return s.expiryAdmission(ctx, r)
	})
}

// Both explicitly selected transports retain the same bounded mutation,
// coordinator, keyed replay, audit, lifecycle and safe-result owner.
func (s *Service) deleteExpired(ctx context.Context, admission func(context.Context) (*expiryPhase, error)) (out apikey.DeleteExpiredResult, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	var p *expiryPhase
	defer func() {
		if recover() != nil {
			out, err = apikey.DeleteExpiredResult{}, identity.UnavailableError{}
			if p != nil && p.binding.CommandID != "" {
				err = identity.UnknownCommitError{CommandID: p.binding.CommandID}
			}
		}
	}()
	p, err = admission(ctx)
	if err != nil {
		return out, err
	}
	if p.cookie != nil {
		valid, stop := context.WithTimeout(ctx, p.until.Sub(s.config().Clock.Now()))
		defer stop()
		ctx = valid
		if err := p.requireCookieWindow(ctx); err != nil {
			return out, err
		}
	}
	p.coordinator, p.registry, err = s.compose(p)
	if err != nil {
		return out, nativeError(ctx, err)
	}
	actor, _ := p.observed.Session.Bindings()
	op := deleteExpiredOperation()
	r := p.request
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	caller := s.decision(scope.TenantID, actor.UserID, op.OperationID, "identity.request-admission", op.OperationID, r.CorrelationID)
	feature := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}
	bound, wire, err := p.coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, p.intent, caller, feature, p)
	defer clear(wire)
	if err != nil {
		return out, nativeError(ctx, err)
	}
	original, err := p.RestoreRequestKey(ctx, bound, wire)
	if err != nil {
		return out, err
	}
	if p.binding != original {
		// Historical inquiry never reconstructs an unexecuted page or renews
		// an old administrator's session. Only proven committed effects expose
		// count/cursor; absence is not evidence that a new sweep is safe.
		p.binding = original
		receipt, e := p.coordinator.RecoverFeatureCommand(ctx, recoveryQuery(original), s.decision(original.TenantID, actor.UserID, op.OperationID, "identity.user", string(actor.UserID), r.CorrelationID))
		if receipt.Binding.CommandID == "" {
			return out, identity.UnknownCommitError{CommandID: original.CommandID}
		}
		return p.result(ctx, receipt, e)
	}
	plan, err := p.plan()
	if err != nil {
		return out, err
	}
	reservation, receipt, err := p.coordinator.ReserveCommand(ctx, p.binding, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return p.result(ctx, receipt, err)
	}
	w, err := p.coordinator.Begin(ctx, reservation)
	if err != nil {
		return out, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	defer p.coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := p.coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		receipt, err = p.coordinator.Abort(w, err)
		return p.result(ctx, receipt, err)
	}
	receipt, err = p.coordinator.Commit(w, provisional)
	return p.result(ctx, receipt, err)
}

func (s *Service) expiryAdmission(ctx context.Context, r apikey.DeleteExpiredRequest) (*expiryPhase, error) {
	started, err := s.primaryTime(ctx)
	if err != nil {
		return nil, err
	}
	observed, err := s.human(ctx, r.Authentication)
	if err != nil {
		return nil, err
	}
	p, err := s.expiryObservedAdmission(ctx, expiryPageRequest{TenantID: r.Authentication.TenantID, IdempotencyKey: r.IdempotencyKey, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}, observed, started, nil)
	if err == nil {
		p.bearer = r.Authentication.Bearer
	}
	return p, err
}

func (s *Service) expiryObservedAdmission(ctx context.Context, r expiryPageRequest, observed session.GetResult, started time.Time, cookie *expiryCookieAdmission) (*expiryPhase, error) {
	b, err := observed.Session.Bindings()
	deadline := expiryProofDeadline(observed.Session, cookie != nil)
	if err != nil || b.TenantID != r.TenantID || !started.Before(deadline) {
		return nil, apikey.ErrDenied
	}
	// This separate tenant-wide resource cannot be satisfied by self-owner
	// policy or by membership in one of the organizations being scanned.
	decision := s.decision(b.TenantID, b.UserID, deleteExpiredOperation().OperationID, "api-key-expiry-batch", string(b.TenantID), r.CorrelationID)
	if err := s.allow(ctx, decision); err != nil {
		return nil, err
	}
	status, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: b.TenantID, UserID: b.UserID})
	if err != nil {
		return nil, nativeError(ctx, err)
	}
	if status.User.Status != identity.StatusActive {
		return nil, apikey.ErrDenied
	}
	p := &expiryPhase{service: s, request: r, cookie: cookie, observed: observed, status: status, started: started, until: minTime(minTime(observed.ValidUntil(), started.Add(20*time.Second)), deadline), changed: make(map[string]bool)}
	for _, id := range s.metadataConfigurationIDs() {
		profile, err := s.selectedConfiguration(id, 0)
		if err != nil {
			return nil, err
		}
		authority, err := s.withConfiguration(profile).configurationAuthority(ctx, b.TenantID)
		if err != nil {
			return nil, err
		}
		p.profiles, p.authorities = append(p.profiles, profile), append(p.authorities, authority)
	}
	if len(p.profiles) == 0 || !p.until.After(started) {
		return nil, apikey.ErrDenied
	}
	p.position = expiryPosition{ConfigurationID: p.profiles[0].Spec().ID, Cutoff: started}
	scope := expiryCursorScope(b.TenantID, b.UserID, p.profiles, s.config().PolicyID, s.config().PolicyVersion)
	if r.Cursor != "" {
		p.position, err = decodeExpiryCursor(r.Cursor, scope, started, p.profiles, s.expiryCursorKeys())
		if err != nil {
			return nil, err
		}
	}
	p.intent, err = expiryPageIntent(r, p.profiles, s.config().PolicyID, s.config().PolicyVersion, cookie != nil)
	if err != nil {
		return nil, err
	}
	p.verified, err = s.primaryTime(ctx)
	if err != nil {
		return nil, err
	}
	if observed.ValidateAt(p.verified) != nil || p.verified.Before(started) || !p.verified.Before(p.until) {
		return nil, apikey.ErrDenied
	}
	if cookie != nil && cookie.original.Validate(cookie.owner.config.Sessions, p.verified) != nil {
		return nil, apikey.ErrDenied
	}
	for _, profile := range p.profiles {
		if p.verified.Sub(started) > profile.Spec().MaximumRead {
			return nil, apikey.ErrDenied
		}
	}
	return p, err
}

func expiryPageIntent(r expiryPageRequest, profiles []apikey.Configuration, policyID string, policyVersion uint64, cookie bool) (identity.RequestIntent, error) {
	specs := make([]apikey.ConfigurationSpec, len(profiles))
	for i, profile := range profiles {
		specs[i] = profile.Spec()
	}
	var cookieProfile string
	if cookie {
		cookieProfile = "ordinary-password-totp-cookie-csrf-v1"
	}
	// Omitting the additive cookie selection retains the exact existing bearer
	// intent. Both remain session-independent for allowed fresh-session recovery;
	// the weaker bearer admission cannot recover a cookie-created batch.
	wire, err := json.Marshal(struct {
		Cursor        string
		Limit         uint16
		Profiles      []apikey.ConfigurationSpec
		PolicyID      string
		PolicyVersion uint64
		CookieProfile string `json:",omitempty"`
	}{r.Cursor, r.Limit, specs, policyID, policyVersion, cookieProfile})
	if err != nil {
		return identity.RequestIntent{}, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	return identity.NewRequestIntent([]identity.FeatureField{{Name: "apikey.expiry.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}})
}

func (*expiryPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey", Version: 1}
}
func (*expiryPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{deleteExpiredOperation()}
}

func (p *expiryPhase) mappingContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	s, _ := p.observed.Session.Bindings()
	op := deleteExpiredOperation()
	if b.Namespace != p.service.config().RequestKeys.Namespace || b.Scope.TenantID != s.TenantID || b.Scope.ActorID != identity.ActorID(s.UserID) || b.Scope.ActorKind != authorization.SubjectUser || b.Scope.Method != "POST" || b.Scope.RouteID != op.OperationID || b.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) || b.PolicyVersion != p.service.config().PolicyVersion || b.Admission.CommandID == "" || b.Admission.FingerprintKeyVersion == 0 || b.IntentDigest == ([32]byte{}) {
		return envelope.Context{}, apikey.ErrInvalid
	}
	wire, err := json.Marshal(struct {
		Namespace string
		Scope     kernel.RequestKeyScope
		Admission kernel.RequestKeyAdmission
		Feature   kernel.FeatureRegistration
		Policy    uint64
		Intent    [32]byte
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	return envelope.NewContext(map[string]string{"profile": "api-key-expiry-batch-v1", "scope": hex.EncodeToString(digest[:])})
}

func (p *expiryPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	want, _ := p.intent.Fields()
	got, ok := intent.Fields()
	if !ok || !reflect.DeepEqual(want, got) {
		return nil, apikey.ErrInvalid
	}
	aad, err := p.mappingContext(b)
	if err != nil {
		return nil, err
	}
	s, _ := p.observed.Session.Bindings()
	op := deleteExpiredOperation()
	correlation := p.request.CorrelationID
	if correlation == "" {
		correlation = string(b.Admission.CommandID)
	}
	p.binding = identity.CommandBinding{CommandID: b.Admission.CommandID, TenantID: s.TenantID, UserID: s.UserID, ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(b.Admission.CommandID), SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.service.config().PolicyID, PolicyVersion: p.service.config().PolicyVersion, CorrelationID: correlation}
	if err := p.mapCommand(); err != nil {
		return nil, err
	}
	wire, err := json.Marshal(storedBinding(p.binding))
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return p.service.seal(ctx, aad, wire)
}

func (p *expiryPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	aad, err := p.mappingContext(b)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	plain, err := p.service.open(ctx, aad, wire, 4096)
	defer clear(plain)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	var original storedBinding
	if decodeCanonical(plain, &original) != nil {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	x := identity.CommandBinding(original)
	if x.ValidateFor(deleteExpiredOperation()) != nil || x.CommandID != b.Admission.CommandID || x.RecordID != string(x.CommandID) || x.TenantID != b.Scope.TenantID || x.ActorID != b.Scope.ActorID || x.ActorKind != b.Scope.ActorKind || x.UserID != identity.UserID(b.Scope.ActorID) || x.PolicyID != p.service.config().PolicyID || x.PolicyVersion != b.PolicyVersion {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	return x, nil
}

func (p *expiryPhase) mapCommand() error {
	if p.cookie != nil {
		var err error
		p.cookie.original, err = p.cookie.owner.config.Sessions.PrepareAPIKeyExpiryAdministrator(p.observed, p.binding, p.cookie.token, p.cookie.owner.config.CSRFKey)
		if err != nil {
			return apikey.ErrDenied
		}
	}
	fields, err := sessionFieldsForExpiry(p)
	if err != nil {
		return err
	}
	spec := identity.FeatureCommandSpec{Binding: p.binding, Operation: deleteExpiredOperation(), Fields: fields}
	if p.cookie != nil {
		p.command, err = identity.NewFeatureCommand(spec)
	} else {
		p.command, err = identity.NewFeatureSessionCommand(spec, p.bearer)
	}
	return err
}

func (p *expiryPhase) plan() (kernel.CommandPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.started, Action: expiryBatchAudit, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: expiryBatchSubject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": expiryBatchSubject, "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, deleteExpiredOperation(), expiryBatchSubject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	plan := kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: deleteExpiredOperation()}, SubjectType: expiryBatchSubject, Lifecycle: &kernel.LifecyclePlan{EventType: "api_key.expired_deleted.v1", AfterVersion: 1}, Audits: []kernel.AuditPlan{{EventType: expiryBatchAudit, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", RetentionPolicyVersion: 1, BindingDigest: digest}}}
	return p.coordinator.PrepareCommandPlan(b, p.command, plan)
}

func (p *expiryPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.service == nil || c != p.command || p.request.Validate() != nil || p.binding.ValidateFor(deleteExpiredOperation()) != nil || p.binding.RecordID != string(p.binding.CommandID) || len(p.profiles) == 0 || len(p.profiles) != len(p.authorities) || plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: deleteExpiredOperation()}) || plan.SubjectType != expiryBatchSubject || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "api_key.expired_deleted.v1", AfterVersion: 1}) || len(plan.Audits) != 1 || plan.Audits[0].EventType != expiryBatchAudit || plan.Audits[0].RetentionClass != "protected" || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 || plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.Capability != nil || plan.OTP != nil || plan.Delivery != nil {
		return apikey.ErrInvalid
	}
	spec, ok := c.Feature()
	if !ok || spec.Binding != p.binding || spec.Operation != deleteExpiredOperation() {
		return apikey.ErrInvalid
	}
	fields, err := sessionFieldsForExpiry(p)
	if err != nil || !reflect.DeepEqual(fields, spec.Fields) {
		return apikey.ErrInvalid
	}
	if !slices.IsSortedFunc(p.profiles, func(a, b apikey.Configuration) int { return strings.Compare(a.Spec().ID, b.Spec().ID) }) {
		return apikey.ErrInvalid
	}
	return nil
}
