package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	oneTapRetirementOperation = "identity.oauth.onetap-origin-retire"
	oneTapRetirementSubject   = "onetap_origin_retirement"
	oneTapRetirementAudit     = "identity.oauth.onetap_origin.retire"
)

// OneTapOriginRetirementOperation selects local original-flow retirement, not
// callback authentication, session issuance or whole-consumer acknowledgement.
func OneTapOriginRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/oauth/onetap", OperationID: oneTapRetirementOperation,
		SchemaID: oneTapRetirementOperation + ".native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// OneTapOriginRetirementDescriptor is the existing native OAuth adapter owner.
func OneTapOriginRetirementDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: oneTapRetirementOperation, Version: 1}
}

// OneTapOriginRetirementLifecycle records one local cleanup checkpoint only.
func OneTapOriginRetirementLifecycle() LifecyclePlan {
	return LifecyclePlan{EventType: "oauth.onetap.origin_retired.v1", AfterVersion: 1}
}

// OneTapOriginRetirementSource freezes one provider-disable generation and the
// original registered connection epoch/profile. These fields are correlations,
// not authority. The native owner must authenticate the committed provider
// cascade and original sealed One Tap custody before changing anything in Work.
// ProviderEpoch is the exact enabled predecessor; DisabledVersion is its later
// disabled connection version. Neither is the provider's protocol version.
type OneTapOriginRetirementSource struct {
	CascadeID                                       identity.CascadeID
	SourceCommandID                                 identity.CommandID
	SourceGeneration                                uint64
	ProviderID                                      string
	ProviderEpoch, ProviderVersion, DisabledVersion uint64
}

// OneTapOriginRetirementScope is available only in the registered original
// Apply. GrantPurpose is the original start's own callback purpose: the
// sign-in purpose for an anonymous start, the link purpose when OriginUserID
// names the signed-in user of a link start. RetirementCommand,
// Fingerprint and ExecutionGeneration come from the sole coordinator's Work;
// they must not be reconstructed from event input or confused with the source
// cascade generation. The original Start command and flow are retained even
// after expiry. This projection grants no source, cookie or callback authority.
type OneTapOriginRetirementScope struct {
	TenantID            identity.TenantID
	OriginCommandID     identity.CommandID
	FlowID              identity.PreAuthTransactionID
	GrantPurpose        string
	OriginUserID        identity.UserID
	Source              OneTapOriginRetirementSource
	RetirementCommand   identity.CommandBinding
	Fingerprint         [32]byte
	ExecutionGeneration uint64
}

// NewOneTapOriginRetirementCommand freezes a credential-free original-flow
// command. RecordID and AnonymousFlowID identify the original flow, and
// CorrelationID identifies its committed Start command. Exact retries use the
// same binding and source; the existing journal is the per-item checkpoint.
func NewOneTapOriginRetirementCommand(b identity.CommandBinding, source OneTapOriginRetirementSource) (identity.Command, error) {
	return newOneTapOriginRetirementCommand(b, source, "")
}

// NewOneTapLinkOriginRetirementCommand freezes the same credential-free
// command for an original signed-in link start, naming its initiating user.
// The user is a locator the kernel checks against the committed start; it
// grants no user authority.
func NewOneTapLinkOriginRetirementCommand(b identity.CommandBinding, source OneTapOriginRetirementSource, user identity.UserID) (identity.Command, error) {
	if user == "" {
		return identity.Command{}, invalidPlan()
	}
	return newOneTapOriginRetirementCommand(b, source, user)
}

func newOneTapOriginRetirementCommand(b identity.CommandBinding, source OneTapOriginRetirementSource, user identity.UserID) (identity.Command, error) {
	fields := []identity.FeatureField{
		{Name: "onetap.retirement.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(source.CascadeID)}},
		{Name: "onetap.retirement.source", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(source.SourceCommandID)}},
		{Name: "onetap.retirement.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.SourceGeneration}},
		{Name: "onetap.retirement.provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: source.ProviderID}},
		{Name: "onetap.retirement.epoch", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.ProviderEpoch}},
		{Name: "onetap.retirement.profile", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.ProviderVersion}},
		{Name: "onetap.retirement.disabled", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.DisabledVersion}},
	}
	if user != "" {
		fields = append(fields, identity.FeatureField{Name: "onetap.retirement.origin-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(user)}})
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: OneTapOriginRetirementOperation(), Fields: fields})
	if err != nil {
		return identity.Command{}, err
	}
	if _, ok := decodeOneTapOriginRetirement(command); !ok {
		return identity.Command{}, invalidPlan()
	}
	return command, nil
}

func oneTapRetirementBindingScope(b identity.CommandBinding) (OneTapOriginRetirementScope, bool) {
	flow, flowErr := identity.ParsePreAuthTransactionID(b.AnonymousFlowID)
	origin, originErr := identity.ParseCommandID(b.CorrelationID)
	if flowErr != nil || originErr != nil || b.ValidateFor(OneTapOriginRetirementOperation()) != nil ||
		b.ActorKind != authorization.SubjectServiceAccount || b.UserID != "" || b.RecordID != string(flow) ||
		origin == b.CommandID || string(origin) == string(flow) || string(b.CommandID) == string(flow) {
		return OneTapOriginRetirementScope{}, false
	}
	return OneTapOriginRetirementScope{TenantID: b.TenantID, OriginCommandID: origin, FlowID: flow, GrantPurpose: oneTapCallbackPurpose}, true
}

func validOneTapRetirementSource(s OneTapOriginRetirementSource, scope OneTapOriginRetirementScope, b identity.CommandBinding) bool {
	_, cascadeErr := identity.ParseCascadeID(string(s.CascadeID))
	_, commandErr := identity.ParseCommandID(string(s.SourceCommandID))
	if cascadeErr != nil || commandErr != nil || s.SourceGeneration != 1 || s.ProviderEpoch == 0 || s.ProviderVersion == 0 ||
		s.DisabledVersion <= s.ProviderEpoch || len(s.ProviderID) < 1 || len(s.ProviderID) > 128 ||
		s.SourceCommandID == b.CommandID || s.SourceCommandID == scope.OriginCommandID || string(s.SourceCommandID) == string(scope.FlowID) {
		return false
	}
	for _, c := range s.ProviderID {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func decodeOneTapOriginRetirement(command identity.Command) (OneTapOriginRetirementScope, bool) {
	f, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, bearer := command.SessionToken()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !ok || cookie || bearer || code || recovery || f.Operation != OneTapOriginRetirementOperation() || len(f.Fields) < 7 || len(f.Fields) > 8 {
		return OneTapOriginRetirementScope{}, false
	}
	scope, ok := oneTapRetirementBindingScope(f.Binding)
	if !ok {
		return OneTapOriginRetirementScope{}, false
	}
	s := &scope.Source
	for _, field := range f.Fields {
		v := field.Value
		switch field.Name {
		case "onetap.retirement.cascade":
			if v.Kind != identity.FeatureText {
				return OneTapOriginRetirementScope{}, false
			}
			s.CascadeID = identity.CascadeID(v.Text)
		case "onetap.retirement.source":
			if v.Kind != identity.FeatureText {
				return OneTapOriginRetirementScope{}, false
			}
			s.SourceCommandID = identity.CommandID(v.Text)
		case "onetap.retirement.provider":
			if v.Kind != identity.FeatureText {
				return OneTapOriginRetirementScope{}, false
			}
			s.ProviderID = v.Text
		case "onetap.retirement.origin-user":
			// A link start's retirement names its initiating user and retires
			// the link grant; the field is absent for an anonymous start.
			if v.Kind != identity.FeatureText || v.Text == "" || len(f.Fields) != 8 {
				return OneTapOriginRetirementScope{}, false
			}
			scope.OriginUserID, scope.GrantPurpose = identity.UserID(v.Text), oneTapLinkCallbackPurpose
		case "onetap.retirement.generation", "onetap.retirement.epoch", "onetap.retirement.profile", "onetap.retirement.disabled":
			if v.Kind != identity.FeatureUint64 {
				return OneTapOriginRetirementScope{}, false
			}
			switch field.Name {
			case "onetap.retirement.generation":
				s.SourceGeneration = v.Uint64
			case "onetap.retirement.epoch":
				s.ProviderEpoch = v.Uint64
			case "onetap.retirement.profile":
				s.ProviderVersion = v.Uint64
			case "onetap.retirement.disabled":
				s.DisabledVersion = v.Uint64
			}
		default:
			return OneTapOriginRetirementScope{}, false
		}
	}
	if len(f.Fields) == 8 && scope.OriginUserID == "" {
		return OneTapOriginRetirementScope{}, false
	}
	if !validOneTapRetirementSource(*s, scope, f.Binding) {
		return OneTapOriginRetirementScope{}, false
	}
	return scope, true
}

// OneTapOriginRetirementScope requires the exact native same-Apply owner and
// closed plan. Source authentication and original custody matching remain the
// native owner's responsibility, as with the existing proxy retirement path.
func (w Work) OneTapOriginRetirementScope(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (OneTapOriginRetirementScope, error) {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return OneTapOriginRetirementScope{}, err
	}
	b, feature, lifecycle, err := w.FeatureScope(owner)
	scope, ok := decodeOneTapOriginRetirement(command)
	if err != nil || !ok || feature != (FeatureRegistration{Operation: OneTapOriginRetirementOperation(), Contributor: OneTapOriginRetirementDescriptor()}) ||
		lifecycle != OneTapOriginRetirementLifecycle() || w.state.execution == nil || w.state.execution.reservation == nil {
		return OneTapOriginRetirementScope{}, w.fail(ctx, invalidPlan())
	}
	plan := w.state.execution.reservation.plan
	if plan == nil || !validOneTapOriginRetirementPlan(b, plan.snapshot()) {
		return OneTapOriginRetirementScope{}, w.fail(ctx, invalidPlan())
	}
	scope.RetirementCommand, scope.Fingerprint, scope.ExecutionGeneration = b, plan.fingerprint, w.state.generation
	if scope.Fingerprint == ([32]byte{}) || scope.ExecutionGeneration == 0 {
		return OneTapOriginRetirementScope{}, w.fail(ctx, invalidWork())
	}
	return scope, nil
}

// MarkOneTapOriginAlreadySettled poisons the original retirement Apply with a
// no-change conflict. The native owner must first authenticate the retirement
// source and confirm in this Work that the exact original flow is already
// consumed or released. Close all owned rows first. This method does not read
// those records or grant retirement authority.
//
// Existing failures are not reclassified. The detail is replayable only after
// the coordinator proves rollback and commits the protected failure terminal;
// it never acknowledges a retirement by this command or an external outcome.
func (w Work) MarkOneTapOriginAlreadySettled(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) error {
	if _, err := w.OneTapOriginRetirementScope(ctx, owner, command); err != nil {
		return err
	}
	if w.state.rows != nil || w.state.featureFailure != 0 {
		return w.fail(ctx, invalidWork())
	}
	err := w.fail(ctx, identity.ConflictError{})
	// Only this exact unwrapped conflict proves fail accepted the new terminal;
	// a wrapped or earlier failure must not be reclassified.
	//glippy:ignore error-type-assertion -- exact unwrapped conflict is the staging proof, as in the proxy retirement
	if _, ok := err.(identity.ConflictError); ok {
		w.state.featureFailure = FeatureFailureOneTapOriginAlreadySettled
	}
	return err
}

func oneTapOriginRetirementSelected(p CommandPlan) bool {
	return p.Feature != nil && p.Feature.Operation.OperationID == oneTapRetirementOperation
}

func validOneTapOriginRetirementPlan(b identity.CommandBinding, p CommandPlan) bool {
	_, scoped := oneTapRetirementBindingScope(b)
	if !scoped || p.Feature == nil || *p.Feature != (FeatureRegistration{Operation: OneTapOriginRetirementOperation(), Contributor: OneTapOriginRetirementDescriptor()}) ||
		p.SubjectType != oneTapRetirementSubject || p.Lifecycle == nil || *p.Lifecycle != OneTapOriginRetirementLifecycle() ||
		len(p.Audits) != 1 || p.Audits[0].EventType != oneTapRetirementAudit || !p.Audits[0].Required || p.Audits[0].RetentionClass != "protected" {
		return false
	}
	noIssuanceOrConsumption := p.Capability == nil && p.CapabilityIssuance == nil && p.AccountLinkState == nil && p.Delivery == nil && p.OTP == nil &&
		p.RiskEvidence == nil && p.CaptchaEvidence == nil && p.CommandCounters == nil && !p.CaptchaReplayReservation
	noAuthenticationEffects := p.MFACompletion == nil && p.MFAContinuation == nil && p.PasskeyRegistration == nil && p.MagicLinkRegistration == nil &&
		!p.SignupAcceptance && !p.SignupCaptchaRequired && !p.MagicLinkRequestAcceptance && !p.PhoneSignupRequestAcceptance
	noOtherMutations := p.IdentifierAdmission == nil && p.APIKeyVerification == nil && p.OrganizationInvitationOrigin == nil && p.SCIMUserUpdate == nil && p.SCIMBulkDenial == 0 &&
		p.SCIMManagedReconcileWithdrawal == nil && p.SCIMReconcileApply == nil && p.SSOBreakGlassConsumption == nil
	noOtherMetadata := !p.CaptchaConfigurationSuccessor && p.SessionBearerSourceVersion == 0 && p.OAuthAccountAccessTokenGeneration == 0 &&
		p.PrivacyExportDownloadGeneration == 0 && p.PrivacyExportCancellationVersion == 0 && p.SSOBreakGlassPolicyVersion == 0 && p.SCIMReconcileDryRunVersion == 0
	return noIssuanceOrConsumption && noAuthenticationEffects && noOtherMutations && noOtherMetadata
}
