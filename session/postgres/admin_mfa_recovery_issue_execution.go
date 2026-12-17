package postgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// AdminMFARecoveryIssueConfig explicitly selects the native issuer, encrypted
// delivery and credential-mutation counters on the capture owner's primary.
// The retained preparation profile must identify the deployment's immutable
// issuance/delivery configuration. Keep its original envelope keys available
// for in-flight work. This config neither installs schemas nor selects HTTP.
type AdminMFARecoveryIssueConfig struct {
	Delivery           mfapg.AdminMFARecoveryIssueDeliveryConfig
	Counters           riskpg.Config
	PreparationCrypto  *envelope.Service
	PreparationKey     string
	PreparationProfile [32]byte
	TTL                time.Duration
}

// AdminMFARecoveryIssueExecutor borrows the independently selected approval
// capture owner, native issuer and delivery contributor. Only committed safe
// command metadata leaves Issue; the credential is never returned to an admin.
type AdminMFARecoveryIssueExecutor struct {
	capture  *AdminMFARecoveryIssueApprovalCapture
	users    *kernel.Repository
	counters *riskpg.Repository
	delivery mfapg.AdminMFARecoveryIssueDeliveryConfig
	input    adminMFARecoveryIssueInputCodec
	output   adminMFARecoveryIssueOutputCodec
	ttl      time.Duration
}

func NewAdminMFARecoveryIssueExecutor(capture *AdminMFARecoveryIssueApprovalCapture, config AdminMFARecoveryIssueConfig) (*AdminMFARecoveryIssueExecutor, error) {
	delivery := config.Delivery
	if capture == nil || capture.pool == nil || capture.actors == nil || config.PreparationCrypto == nil ||
		!scopeID(config.PreparationKey) || config.PreparationProfile == ([32]byte{}) || config.TTL < time.Second ||
		config.TTL > 5*time.Minute || config.TTL%time.Second != 0 ||
		delivery.Issuer == nil || delivery.Codec == nil || delivery.Delivery == nil || delivery.Renderer == nil || delivery.Resolver == nil ||
		config.Counters.CommandCounters == nil || !config.Counters.EnforceLockouts {
		return nil, session.ErrInvalidInput
	}
	counters, err := riskpg.NewRepository(config.Counters)
	if err != nil {
		return nil, err
	}
	selection, err := config.Counters.CommandCounters.Policy.Admit(risk.Action(adminMFARecoveryIssueAction))
	if err != nil || selection.Profile.Class != risk.CredentialMutation || selection.Profile.Phase != risk.ReserveWithCommand {
		return nil, session.ErrInvalidInput
	}
	users, err := kernel.NewRepository(capture.pool, kernel.Config{MaximumDuration: capture.config.Coordinator.MaximumDuration})
	if err != nil {
		return nil, err
	}
	delivery.AllowedEndpoints = slices.Clone(delivery.AllowedEndpoints)
	delivery.Locales = slices.Clone(delivery.Locales)
	return &AdminMFARecoveryIssueExecutor{
		capture: capture, users: users, counters: counters, delivery: delivery, ttl: config.TTL,
		input:  adminMFARecoveryIssueInputCodec{crypto: config.PreparationCrypto, activeKey: config.PreparationKey, profile: config.PreparationProfile},
		output: adminMFARecoveryIssueOutputCodec{crypto: config.PreparationCrypto, activeKey: config.PreparationKey, profile: config.PreparationProfile},
	}, nil
}

// Issue admits the actual administrator's fresh native cookie/CSRF. Network
// identifies the request's trusted transport attribution, not an administrative
// request-body field. Exact keyed retry uses the original encrypted inputs and
// once-generated output. A committed result establishes durable issuance and
// queuing, not dispatch, recipient possession or an authenticated session.
func (s *AdminMFARecoveryIssueExecutor) Issue(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, network string) (identity.CommandResult, error) {
	if ctx == nil || s == nil || s.capture == nil || key == (identity.IdempotencyKey{}) ||
		intent.Validate() != nil || approval.Validate() != nil || !scopeID(network) {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.capture.config.Coordinator.MaximumDuration)
	defer cancel()
	actor, err := s.capture.actors.PrepareIssue(call, intent, req, csrf)
	if err != nil {
		return identity.CommandResult{}, err
	}
	original, err := actor.Original()
	if err != nil {
		return identity.CommandResult{}, err
	}
	nativeSession, err := original.Session.Bindings()
	if err != nil {
		return identity.CommandResult{}, err
	}
	remaining := actor.ValidUntil().Sub(s.capture.actors.clock.Now())
	if remaining <= 0 {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	call, cancelOriginal := context.WithTimeout(call, remaining)
	defer cancelOriginal()

	caller := s.capture.caller(intent)
	caller.Request.Subject.ID = authorization.SubjectID(intent.Spec().AdministratorID)
	caller.Request.Action = authorization.Action(adminMFARecoveryIssueAction)
	if err := s.capture.allow(call, caller); err != nil {
		return identity.CommandResult{}, err
	}
	if err := s.capture.allow(call, s.capture.caller(intent)); err != nil {
		return identity.CommandResult{}, err
	}
	phase := &adminMFARecoveryIssuePhase{owner: s, intent: intent, approval: approval, actor: actor, network: network,
		sessionID: nativeSession.SessionID, networkDigest: adminMFARecoveryIssueNetworkDigest(network)}
	clearRequest, err := phase.keyIntent()
	if err != nil {
		return identity.CommandResult{}, err
	}
	phase.request = clearRequest
	c, contributors, err := s.coordinator(phase)
	if err != nil {
		return identity.CommandResult{}, err
	}
	keyCaller := caller.Clone()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(adminMFARecoveryIssueAction)}
	scope := kernel.RequestKeyScope{TenantID: intent.Spec().TenantID, ActorID: intent.Spec().AdministratorID,
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: adminMFARecoveryIssueAction}
	retained, wire, err := c.ResolvePreparedRequestKey(call, scope, key, clearRequest, keyCaller, adminMFARecoveryIssueRegistration(), phase)
	defer clear(wire)
	if err != nil {
		return identity.CommandResult{}, err
	}
	if err := phase.bindInput(call, retained, wire); err != nil {
		return identity.CommandResult{}, err
	}
	b := phase.binding
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	admission, err := c.ObserveCommandAdmission(call, query, phase.administrator)
	if err != nil {
		return identity.CommandResult{}, err
	}
	if admission.Validate() != nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	if !admission.Absent && admission.Record.Outcome != identity.CommitOutcomeInProgress {
		result, err := c.RecoverFeatureCommand(call, query, phase.administrator)
		return adminMFARecoveryIssueResult(b, phase.intent.Spec().ResetFactorAuthorityVersion, result, err)
	}
	if err := phase.preparePlan(c, contributors); err != nil {
		return identity.CommandResult{}, err
	}
	result, err := c.ExecutePreparedFeature(call, phase.command, phase.base)
	return adminMFARecoveryIssueResult(b, phase.intent.Spec().ResetFactorAuthorityVersion, result, err)
}

func (s *AdminMFARecoveryIssueExecutor) coordinator(phase *adminMFARecoveryIssuePhase) (*kernel.Coordinator, []kernel.ContributorDescriptor, error) {
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	base := []kernel.Contributor{s.users, audit, outbox, phase, s.counters}
	registry, err := kernel.NewContributorRegistry(append(slices.Clone(base), s.delivery.Issuer, s.delivery.Delivery))
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.capture.pool, registry, s.capture.config.Coordinator, s.capture.config.RequestKeys)
	descriptors := make([]kernel.ContributorDescriptor, len(base))
	for i, owner := range base {
		descriptors[i] = owner.Descriptor()
	}
	return c, descriptors, err
}

func adminMFARecoveryIssueResult(binding identity.CommandBinding, factorVersion uint64, result identity.CommandResult, err error) (identity.CommandResult, error) {
	if result == (identity.CommandResult{}) && err != nil {
		return result, err
	}
	if result.Validate() != nil || result.Binding != binding || result.Feature == nil || result.Feature.Operation != adminMFARecoveryIssueRegistration().Operation ||
		result.Cascade != nil || factorVersion < 2 {
		return identity.CommandResult{}, identity.UnknownCommitError{CommandID: binding.CommandID}
	}
	if result.Outcome == identity.CommitOutcomeCommitted && (err != nil || result.AuditEventID == "" || result.Feature.BeforeVersion != factorVersion || result.Feature.AfterVersion != factorVersion) {
		return identity.CommandResult{}, identity.UnknownCommitError{CommandID: binding.CommandID}
	}
	return result, err
}

func adminMFARecoveryIssueNetworkDigest(network string) [32]byte {
	return sha256.Sum256(append([]byte("identity.admin.mfa-recovery-issue.native-network.v1\x00"), network...))
}

func (AdminMFARecoveryIssueConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueConfig(redacted)"))
}
func (AdminMFARecoveryIssueConfig) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueConfig(redacted)")
}
func (AdminMFARecoveryIssueConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
