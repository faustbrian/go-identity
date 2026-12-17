package postgres

import (
	"context"
	"crypto/sha256"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Invocation-local inputs restored by the native owner's authenticated envelope.
// The retained ciphertext remains owned by the kernel preparation journal.
type adminMFARecoveryIssueApplyInput struct {
	command          identity.Command
	intent           mfa.AdminMFARecoveryIssueIntent
	approval         mfa.AdminMFARecoveryIssueApprovalReference
	actor            AdminMFARecoveryIssueActor
	authorize        authorization.Service
	administrator    authorization.DecisionContext
	approver         authorization.DecisionContext
	channel          kernel.AdminMFARecoveryIssueChannel
	recipient        kernel.RecipientRecord
	capability       mfa.AdminMFARecoveryCapabilitySpec
	profile          mfa.AdminMFARecoveryCapabilityProfile
	delivery         mfapg.AdminMFARecoveryIssueDelivery
	plan             kernel.CommandPlan
	outputGeneration uint64
	outputDigest     [32]byte
}

// This state has no Work, recipient, secret, generation machinery or recovery
// claim. Keep it only until the same synchronous invocation's final commit check.
type adminMFARecoveryIssueCommitState struct {
	command         identity.Command
	binding         identity.CommandBinding
	actor           AdminMFARecoveryIssueActor
	authorize       authorization.Service
	administrator   authorization.DecisionContext
	approver        authorization.DecisionContext
	approvalUntil   time.Time
	issuedAt        time.Time
	capabilityUntil time.Time
	factorVersion   uint64
}

func applyAdminMFARecoveryIssue(ctx context.Context, w kernel.Work, owner kernel.FeaturePreparationContributor, in adminMFARecoveryIssueApplyInput) (identity.FeatureReceipt, adminMFARecoveryIssueCommitState, error) {
	deny := func(err error) (identity.FeatureReceipt, adminMFARecoveryIssueCommitState, error) {
		return identity.FeatureReceipt{}, adminMFARecoveryIssueCommitState{}, err
	}
	if ctx == nil || owner == nil || in.actor.state == nil || in.actor.state.source == nil || nilIssueDependency(in.authorize) {
		return deny(identity.ForbiddenError{})
	}
	if err := w.RequireFeatureCommand(ctx, owner, in.command); err != nil {
		return deny(err)
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil {
		return deny(err)
	}
	if err := in.validate(binding, registration, life); err != nil {
		return deny(err)
	}
	if err := owner.ValidateFeatureCommand(in.command, in.plan); err != nil {
		return deny(err)
	}
	wire, generation, err := w.FeaturePreparationOutput(owner)
	if err != nil {
		return deny(err)
	}
	err = adminMFARecoveryIssueOutputMatches(wire, generation, in.outputGeneration, in.outputDigest)
	clear(wire)
	if err != nil {
		return deny(err)
	}

	// The capability consumption owner takes this family fence before native
	// authority. Issuer.Stage takes it reentrantly; acquiring it after factors
	// would invert that owner's existing lock order.
	scope, err := issuerpg.AdminMFARecoveryScopeFromBinding(binding)
	if err != nil {
		return deny(err)
	}
	if err := issuerpg.LockAdminMFARecoverySupersession(ctx, w, owner, scope); err != nil {
		return deny(err)
	}
	approval, err := mfapg.ObserveAdminMFARecoveryIssueApproval(ctx, w, owner, in.command, in.approval, in.intent)
	if err != nil {
		return deny(err)
	}
	if approval.Authorization().Scope.PolicyNamespace != in.actor.state.source.profile.PolicyNamespace {
		return deny(identity.ForbiddenError{})
	}
	// Consumption proves the immutable capture, fences all three user rows in
	// canonical order and the original approver epoch, then reserves this exact
	// approval for the original issue command. Later denials roll back together.
	if err := mfapg.StageAdminMFARecoveryIssueApprovalConsumption(ctx, w, owner, in.command, approval); err != nil {
		return deny(err)
	}
	if err := w.RequireAdminMFARecoveryIssueOriginalReset(ctx, owner, in.command, in.capability.ResetCommandID, in.capability.ResetFactorAuthorityVersion, in.capability.ResetCascadeID, in.capability.ResetCascadeGeneration); err != nil {
		return deny(err)
	}
	// The recipient guard checks the original channel digest and exact live
	// identifier before comparing the whole delivery snapshot in one fence.
	if err := kernel.RequireAdminMFARecoveryIssueRecipient(ctx, w, owner, in.command, in.channel, in.recipient); err != nil {
		return deny(err)
	}
	// Actor.RequireCurrent also checks these native fences. Acquire them before
	// either factor owner so target-first ordering never moves directory or
	// authorization acquisition behind a factor lock.
	original, err := in.actor.Original()
	if err != nil {
		return deny(err)
	}
	actorBinding := binding
	actorBinding.UserID = identity.UserID(binding.ActorID)
	directory, credential, policy, err := OriginalMFAPasswordSessionAdmission(in.actor.state.source.profile, original.Session, actorBinding)
	if err != nil {
		return deny(err)
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, directory); err != nil {
		return deny(err)
	}
	if _, err := w.RequireActiveActorCredential(ctx, owner, credential); err != nil {
		return deny(err)
	}
	if err := w.RequireActiveActorAuthorization(ctx, owner, policy); err != nil {
		return deny(err)
	}

	// Both native guards take factor-authority UPDATE locks. Ordering by user
	// avoids opposite administrator/target deadlocks without a second lock owner.
	// Equal IDs are reentrant; never acquire a SHARE lock and then upgrade it.
	targetFirst := in.intent.Spec().UserID <= identity.UserID(in.intent.Spec().AdministratorID)
	if targetFirst {
		if _, err := mfapg.RequireAdminMFARecoveryIssueTargetFactor(ctx, w, owner, in.command, in.intent); err != nil {
			return deny(err)
		}
	}
	if err := in.actor.RequireCurrent(ctx, w, owner, in.command); err != nil {
		return deny(err)
	}
	if !targetFirst {
		if _, err := mfapg.RequireAdminMFARecoveryIssueTargetFactor(ctx, w, owner, in.command, in.intent); err != nil {
			return deny(err)
		}
	}
	state := adminMFARecoveryIssueCommitState{
		command: in.command, binding: binding, actor: in.actor, authorize: in.authorize,
		administrator: in.administrator.Clone(), approver: in.approver.Clone(), approvalUntil: approval.ValidUntil(),
		issuedAt: in.capability.IssuedAt, capabilityUntil: in.capability.ExpiresAt, factorVersion: in.capability.ResetFactorAuthorityVersion,
	}
	if err := checkAdminMFARecoveryIssueCommit(ctx, w, owner, in.command, state); err != nil {
		return deny(err)
	}
	if err := mfapg.StageAdminMFARecoveryIssueDelivery(ctx, w, owner, in.command, in.plan, in.delivery); err != nil {
		return deny(err)
	}
	return identity.FeatureReceipt{Operation: registration.Operation, BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, state, nil
}

func (in adminMFARecoveryIssueApplyInput) validate(binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan) error {
	deny := identity.ForbiddenError{}
	if in.intent.Validate() != nil || in.approval.Validate() != nil || registration != adminMFARecoveryIssueRegistration() ||
		life != (kernel.LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: in.intent.Spec().ResetFactorAuthorityVersion, AfterVersion: in.intent.Spec().ResetFactorAuthorityVersion}) {
		return deny
	}
	if in.actor.state == nil || in.actor.state.operation != adminMFARecoveryIssueAction {
		return deny
	}
	actorDigest, err := in.actor.state.intent.Digest()
	if err != nil {
		return deny
	}
	intentDigest, err := in.intent.Digest()
	if err != nil || actorDigest != intentDigest {
		return deny
	}
	c := in.capability
	if _, err := in.profile.PreparePayload(c); err != nil {
		return deny
	}
	expected, channel, err := adminMFARecoveryIssueCommand(binding, in.intent, in.approval, kernel.UserAuthorityAdmission{
		UserAuthorityVersion: c.UserAuthorityVersion, IdentifierAuthorityVersion: c.IdentifierAuthorityVersion, CredentialAuthorityVersion: c.CredentialAuthorityVersion,
	})
	if err != nil || channel != in.channel {
		return deny
	}
	if !adminMFARecoveryIssueWorkCommandMatches(expected, in.command) {
		return deny
	}
	s := in.intent.Spec()
	if c.IssueCommandID != binding.CommandID || c.TenantID != s.TenantID || c.UserID != s.UserID || c.ResetCommandID != s.ResetCommandID ||
		c.ResetFactorAuthorityVersion != s.ResetFactorAuthorityVersion || c.ResetCascadeID != s.ResetCascadeID || c.ResetCascadeGeneration != s.ResetCascadeGeneration ||
		c.IdentifierID != s.IdentifierID || c.IdentifierKind != s.IdentifierKind || c.IdentifierVersion != s.IdentifierVersion || c.VerificationVersion != s.VerificationVersion {
		return deny
	}
	issued, delivered, err := in.delivery.Plans()
	if err != nil || in.plan.CapabilityIssuance == nil || in.plan.Delivery == nil || len(issued.Grants) != 1 || len(delivered.Intents) != 1 ||
		!reflect.DeepEqual(issued, *in.plan.CapabilityIssuance) || !reflect.DeepEqual(delivered, *in.plan.Delivery) ||
		!issued.Grants[0].ExpiresAt.Equal(c.ExpiresAt) || !delivered.Intents[0].ExpiresAt.Equal(c.ExpiresAt) {
		return deny
	}
	administrator, err := adminMFARecoveryIssueDecisionContext(binding, in.intent, s.AdministratorID, adminMFARecoveryIssueAction)
	if err != nil || !adminMFARecoveryIssueDecisionMatches(in.administrator, administrator) {
		return deny
	}
	approver, err := adminMFARecoveryIssueDecisionContext(binding, in.intent, s.ApproverID, adminMFARecoveryIssueApprovalAction)
	if err != nil || !adminMFARecoveryIssueDecisionMatches(in.approver, approver) {
		return deny
	}
	return nil
}

// PrepareCommandCounters adds four fields to this native credential-mutation
// command. The registered risk owner authenticates their values against the
// reserved counter plan; this check preserves the exact remaining MFA input
// and excludes fields from other counter profiles.
func adminMFARecoveryIssueWorkCommandMatches(domain, prepared identity.Command) bool {
	want, expected := domain.Feature()
	got, actual := prepared.Feature()
	if !expected || !actual || len(got.Fields) != len(want.Fields)+4 {
		return false
	}
	var network, session, preparedAt, keyVersions bool
	fields := make([]identity.FeatureField, 0, len(want.Fields))
	for _, field := range got.Fields {
		value := field.Value
		switch field.Name {
		case "counter.network":
			network = value.Kind == identity.FeatureText && value.Text != ""
		case "counter.session":
			session = value.Kind == identity.FeatureText && value.Text != ""
		case "counter.prepared-at":
			preparedAt = value.Kind == identity.FeatureTime && !value.Time.IsZero()
		case "counter.key-versions":
			keyVersions = value.Kind == identity.FeatureBytes && len(value.Bytes) > 0 && len(value.Bytes)%4 == 0
		default:
			fields = append(fields, field)
		}
	}
	got.Fields = fields
	return network && session && preparedAt && keyVersions && reflect.DeepEqual(want, got)
}

func adminMFARecoveryIssueOutputMatches(wire []byte, actual, original uint64, digest [32]byte) error {
	if len(wire) == 0 || actual == 0 || actual != original || digest == ([32]byte{}) || sha256.Sum256(wire) != digest {
		return identity.ForbiddenError{}
	}
	return nil
}

func checkAdminMFARecoveryIssueCommit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, state adminMFARecoveryIssueCommitState) error {
	if ctx == nil || owner == nil || command == (identity.Command{}) || command != state.command || state.actor.state == nil ||
		state.actor.state.source == nil || nilIssueDependency(state.authorize) {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil || binding != state.binding || registration != adminMFARecoveryIssueRegistration() || state.factorVersion == 0 ||
		life != (kernel.LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: state.factorVersion, AfterVersion: state.factorVersion}) {
		return identity.ForbiddenError{}
	}
	policy := &IssueExecutor{authorize: state.authorize, clock: state.actor.state.source.clock}
	if err := policy.allow(ctx, state.administrator.Clone()); err != nil {
		return err
	}
	if err := policy.allow(ctx, state.approver.Clone()); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err := state.checkDeadlines(now); err != nil {
		return err
	}
	// Apply retains all original actor/session/CSRF, approver, factor and channel
	// locks. The final check must not refresh any original proof or cutoff.
	return state.actor.CheckOriginalAt(now)
}

func (s adminMFARecoveryIssueCommitState) checkDeadlines(now time.Time) error {
	if now.IsZero() || s.approvalUntil.IsZero() || s.issuedAt.IsZero() || s.capabilityUntil.IsZero() ||
		now.Before(s.issuedAt) || !now.Before(s.approvalUntil) || !now.Before(s.capabilityUntil) {
		return identity.ForbiddenError{}
	}
	return nil
}

// Both decisions describe the original approved issue scope. The operation and
// actor remain distinct; neither decision stands in for the committed approval.
func adminMFARecoveryIssueDecisionContext(b identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent, actor identity.ActorID, action string) (authorization.DecisionContext, error) {
	if intent.Validate() != nil || b.ValidateFor(adminMFARecoveryIssueRegistration().Operation) != nil ||
		!adminMFARecoveryIssueActorIdentityMatches(intent, action, b.TenantID, actor) {
		return authorization.DecisionContext{}, identity.ForbiddenError{}
	}
	s := intent.Spec()
	if b.UserID != s.UserID || b.ActorID != s.AdministratorID || b.ActorKind != authorization.SubjectUser {
		return authorization.DecisionContext{}, identity.ForbiddenError{}
	}
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)},
		Action:  authorization.Action(action), Tenant: authorization.TenantID(s.TenantID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(s.UserID)},
		Attributes: authorization.Attributes{
			"mfa.recovery.issue.administrator":            authorization.StringValue(string(s.AdministratorID)),
			"mfa.recovery.issue.reset-command":            authorization.StringValue(string(s.ResetCommandID)),
			"mfa.recovery.issue.factor-authority-version": authorization.StringValue(strconv.FormatUint(s.ResetFactorAuthorityVersion, 10)),
			"mfa.recovery.issue.cascade":                  authorization.StringValue(string(s.ResetCascadeID)),
			"mfa.recovery.issue.cascade-generation":       authorization.StringValue(strconv.FormatUint(s.ResetCascadeGeneration, 10)),
			"mfa.recovery.issue.identifier":               authorization.StringValue(string(s.IdentifierID)),
			"mfa.recovery.issue.identifier-kind":          authorization.StringValue(string(s.IdentifierKind)),
			"mfa.recovery.issue.identifier-version":       authorization.StringValue(strconv.FormatUint(s.IdentifierVersion, 10)),
			"mfa.recovery.issue.verification-version":     authorization.StringValue(strconv.FormatUint(s.VerificationVersion, 10)),
		},
	}}, nil
}

func adminMFARecoveryIssueDecisionMatches(actual, expected authorization.DecisionContext) bool {
	return actual.PolicyRevision == expected.PolicyRevision && actual.CorrelationID == expected.CorrelationID &&
		reflect.DeepEqual(actual.Request.Subject, expected.Request.Subject) && actual.Request.Action == expected.Request.Action &&
		actual.Request.Tenant == expected.Request.Tenant && reflect.DeepEqual(actual.Request.Resource, expected.Request.Resource) &&
		reflect.DeepEqual(actual.Request.Attributes, expected.Request.Attributes)
}
