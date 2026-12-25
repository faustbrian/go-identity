package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// CookieLabelCommandConfig opts the strict native label updater into
// durable transport key correlation. Install the existing request-key,
// update and cookie record migrations. All primary resources are borrowed.
type CookieLabelCommandConfig struct {
	Execution    UpdateExecutorConfig
	RequestKeys  kernel.RequestKeyConfig
	IssueKey     session.CSRFKey
	RetainedKeys []session.CSRFKey
}

// CookieLabelCommand owns request correlation and outcome-only history on top
// of the original native update transaction. It opens no independent journal,
// starts no goroutines and is safe for concurrent calls.
type CookieLabelCommand struct {
	executor *UpdateExecutor
	updater  *session.CookieSessionUpdater
	keys     *kernel.Coordinator
}

// NewCookieLabelCommand selects the existing primary reader, protected write
// and explicit request-key namespace. It never mounts a route or performs IO.
func NewCookieLabelCommand(pool *database.Pool, config CookieLabelCommandConfig) (*CookieLabelCommand, error) {
	e, err := NewCookieUpdateExecutor(pool, config.Execution, config.RetainedKeys)
	if err != nil {
		return nil, err
	}
	x := e.cookie.config.Execution
	base, err := session.NewSessionUpdater(e.sessions, e, session.UpdateConfig{
		PolicyID: x.PolicyID, PolicyVersion: x.PolicyVersion, MaximumDuration: x.Coordinator.MaximumDuration,
	})
	if err != nil {
		return nil, err
	}
	updater, err := session.NewCookieSessionUpdater(base, config.IssueKey, config.RetainedKeys)
	if err != nil {
		return nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	config.RequestKeys.Policy = policy
	x.Coordinator.AdmissionPolicy, x.Coordinator.QueryPolicy = &policy, &policy
	keys, err := kernel.NewCoordinatorWithRequestKeys(pool, e.owned.registry, x.Coordinator, config.RequestKeys)
	if err != nil {
		return nil, err
	}
	return &CookieLabelCommand{executor: e, updater: updater, keys: keys}, nil
}

// CookieLabelCommandRequest uses the exact original cookie, a current
// stored proof, and a trusted transport-acquired idempotency key. Only the
// current session's label is mutable; an empty label clears it.
type CookieLabelCommandRequest struct {
	Source          session.GetRequest
	Proof           session.CSRFToken
	RequestKey      identity.IdempotencyKey
	SessionID       string
	ExpectedVersion uint64
	DeviceLabel     string
}

// UpdateCookieLabel runs the bounded shared quota callback only for the
// authorized original user, before touching command history. A matching
// existing key acknowledges the original outcome against its retained intent,
// even if the request's original expected version is now historical. A newly
// rotated bearer is a different credential. Only a freshly acknowledged exact
// commit can carry new synchronizer custody.
func (s *CookieLabelCommand) UpdateCookieLabel(ctx context.Context, req CookieLabelCommandRequest, admit func(context.Context, identity.UserID) error) (out session.CookieUpdateResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = session.CookieUpdateResult{}, session.ErrUnavailable
		}
	}()
	if s == nil || s.keys == nil || ctx == nil || admit == nil || req.Source.Credential.Kind() != session.CredentialCookie ||
		req.RequestKey == (identity.IdempotencyKey{}) ||
		!scopeID(req.SessionID) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) ||
		len(req.DeviceLabel) > 128 || !utf8.ValidString(req.DeviceLabel) || strings.ContainsFunc(req.DeviceLabel, unicode.IsControl) {
		return out, session.ErrInvalidInput
	}
	e := s.executor
	ctx, cancel := context.WithTimeout(ctx, e.owned.maximumDuration)
	defer cancel()
	original, err := e.sessions.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	spec, err := original.Session.Bindings()
	if !original.Authenticated || err != nil || spec.TenantID != req.Source.TenantID || spec.SessionID != req.SessionID {
		return out, session.ErrUnauthenticated
	}
	now := e.owned.clock.Now()
	if original.ValidateAt(now) != nil {
		return out, session.ErrUnauthenticated
	}
	if _, err = selectRevokeCSRFKey(original.Session, req.Proof, e.cookie.keys); err != nil {
		return out, err
	}
	ctx, stop := context.WithTimeout(ctx, original.ValidUntil().Sub(now))
	defer stop()
	correlation, err := identity.NewCommandID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	op := session.UpdateOperation()
	actor := identity.ActorID(spec.UserID)
	binding := identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: actor,
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: spec.SessionID, PolicyID: e.owned.policyID, PolicyVersion: e.owned.policyVersion, CorrelationID: string(correlation)}
	caller := e.updateCaller(binding)
	if err = e.owned.allow(ctx, caller); err != nil {
		return out, err
	}
	if err = admit(ctx, spec.UserID); err != nil {
		return out, err
	}
	if err = s.checkOriginal(ctx, original); err != nil {
		return out, err
	}
	intent, err := labelRequestIntent(req, spec, binding)
	if err != nil {
		return out, err
	}
	keyCaller := caller
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	scope := kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: actor, ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	key, err := s.keys.ResolveRequestKey(ctx, scope, req.RequestKey, intent, keyCaller)
	if err != nil {
		return out, err
	}
	q := identity.RecoveryQuery{CommandID: key.CommandID, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: actor,
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: spec.SessionID}
	if err = s.checkOriginal(ctx, original); err != nil {
		return out, err
	}
	observed, err := s.keys.ObserveCommandAdmission(ctx, q, caller)
	if observed.Validate() == nil && !observed.Absent {
		return s.recover(ctx, req, original, q, caller)
	}
	if err != nil {
		return out, err
	}
	if !observed.Absent {
		return out, session.ErrUnavailable
	}
	prepared, err := s.updater.Prepare(original, session.UpdatePreparation{
		CommandID: key.CommandID, CorrelationID: string(key.CommandID), SessionID: req.SessionID,
		ExpectedVersion: req.ExpectedVersion, DeviceLabel: req.DeviceLabel,
	}, req.Proof)
	if err != nil {
		return out, err
	}
	out, err = s.updater.Update(ctx, prepared)
	var conflict identity.ConflictError
	if errors.As(err, &conflict) || out.Replayed || out.CommitOutcome == identity.CommitOutcomeConflict {
		// A second contender can see the same mapping before the first reserves
		// it. Their ephemeral digests differ; the original journal still wins.
		if h, _ := s.keys.ObserveCommandAdmission(ctx, q, caller); h.Validate() == nil && !h.Absent {
			return s.recover(ctx, req, original, q, caller)
		}
	}
	return out, err
}

func (s *CookieLabelCommand) checkOriginal(ctx context.Context, original session.GetResult) error {
	now := s.executor.owned.clock.Now()
	if cause := identity.CallerCause(ctx); cause != nil {
		return readError(ctx, cause)
	}
	if original.ValidateAt(now) != nil {
		return session.ErrUnauthenticated
	}
	return nil
}

func (s *CookieLabelCommand) recover(ctx context.Context, req CookieLabelCommandRequest, original session.GetResult, q identity.RecoveryQuery, caller authorization.DecisionContext) (session.CookieUpdateResult, error) {
	if err := s.checkOriginal(ctx, original); err != nil {
		return session.CookieUpdateResult{}, err
	}
	receipt, cause := s.executor.RecoverUpdateCommand(ctx, q, caller)
	if receipt.Outcome == identity.CommitOutcomeInvalid {
		if cause == nil {
			cause = session.ErrUnavailable
		}
		return session.CookieUpdateResult{}, cause
	}
	if receipt.Validate() != nil || receipt.Binding.CommandID != q.CommandID || receipt.Feature == nil || receipt.Feature.Operation != session.UpdateOperation() {
		return session.CookieUpdateResult{}, session.ErrUnavailable
	}
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		transition := kernel.LifecyclePlan{BeforeVersion: req.ExpectedVersion, AfterVersion: req.ExpectedVersion + 1}
		if receipt.Feature.BeforeVersion != transition.BeforeVersion || receipt.Feature.AfterVersion != transition.AfterVersion {
			return session.CookieUpdateResult{}, identity.ConflictError{}
		}
		retained, err := s.executor.owned.native.readUpdate(ctx, receipt.Binding, transition)
		if err != nil {
			return session.CookieUpdateResult{}, err
		}
		if retained.disposed {
			return session.CookieUpdateResult{}, session.ErrUnauthenticated
		}
		source, sourceErr := retained.source.Bindings()
		current, currentErr := original.Session.Bindings()
		if sourceErr != nil || currentErr != nil {
			return session.CookieUpdateResult{}, session.ErrUnavailable
		}
		if source.Lookup != current.Lookup || retained.label != sha256.Sum256([]byte(req.DeviceLabel)) || retained.successor.CSRFState() == (session.CSRFState{}) {
			return session.CookieUpdateResult{}, identity.ConflictError{}
		}
	}
	if err := s.checkOriginal(ctx, original); err != nil {
		return session.CookieUpdateResult{}, err
	}
	return session.CookieUpdateResult{UpdateResult: session.UpdateResult{
		CommandID: q.CommandID, CommitOutcome: receipt.Outcome, Recovery: q, RetryAfter: receipt.RetryAfter, Replayed: true,
	}}, cause
}

func labelRequestIntent(req CookieLabelCommandRequest, spec session.SessionSpec, binding identity.CommandBinding) (identity.RequestIntent, error) {
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		text("label.profile", "cookie-label-v1"), text("label.schema", binding.SchemaID), number("label.schema-version", uint64(binding.SchemaVersion)),
		text("label.tenant", string(spec.TenantID)), text("label.user", string(spec.UserID)), text("label.session", req.SessionID),
		text("label.family", spec.FamilyID), text("label.audience", spec.Audience), text("label.policy", binding.PolicyID),
		number("label.policy-version", binding.PolicyVersion), number("label.expected-version", req.ExpectedVersion), text("label.value", req.DeviceLabel),
		// Version-only label edits keep this digest. A separate refresh/rotation
		// must not admit a different bearer to this original command history.
		number("label.lookup-key-version", uint64(spec.Lookup.KeyVersion)),
		{Name: "label.lookup-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: spec.Lookup.Sum[:]}},
	})
}

// Format withholds key configuration, connection details and request custody.
func (CookieLabelCommandConfig) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.CookieLabelCommandConfig(redacted)")
}
func (CookieLabelCommand) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.CookieLabelCommand(redacted)")
}
func (CookieLabelCommandRequest) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "postgres.CookieLabelCommandRequest(redacted)")
}

func (CookieLabelCommandConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (CookieLabelCommand) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (CookieLabelCommandRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
