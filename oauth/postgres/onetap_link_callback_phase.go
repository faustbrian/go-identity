package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const oneTapLinkCallbackAudit = "identity.account.link"

type oneTapLinkCallbackPhase struct {
	service                      *OneTapLinkCompletionService
	registry                     *kernel.ContributorRegistry
	request                      OneTapLinkCallbackRequest
	submitted                    oneTapSubmittedCallback
	original, command            identity.Command
	binding                      identity.CommandBinding
	browser                      session.PreAuthTransaction
	browserSpec                  session.ProviderPreAuthTransactionSpec
	cookie                       session.TokenDigest
	grant                        oneTapVerifiedCallbackGrant
	link                         *oneTapLinkStart
	directory, sessionDirectory  kernel.DirectoryAuthorityAdmission
	actor                        kernel.CredentialAdmission
	policy                       kernel.UserAuthorizationAdmission
	factorVersion                uint64
	readStarted, authenticatedAt time.Time
	execution                    *oneTapLinkCallbackExecution
	generated                    uint64
	applied                      bool
}

type oneTapLinkCallbackExecution struct {
	intent      kernel.OneTapExplicitLinkIntent
	admission   risk.AuthenticationAdmission
	readStarted time.Time
	generation  uint64
	digest      [32]byte
}

// The link output keeps only the proposed account change and original
// deadlines, never the assertion, flow cookie or session bearer.
type oneTapLinkCallbackOutput struct {
	Schema                         uint8
	Change                         identity.AccountLinkChange
	ValidUntil                     time.Time
	ProviderExpiresAt, ReadStarted time.Time
	Admission                      signinStoredAdmission
}

func (*oneTapLinkCallbackPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-completion", Version: 1}
}

func (*oneTapLinkCallbackPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OneTapLinkCallbackOperation()}
}

func (p *oneTapLinkCallbackPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: kernel.OneTapLinkCallbackOperation()}
}

func oneTapLinkCallbackLifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "social_provider.account_linked.v1", BeforeVersion: 1, AfterVersion: 2}
}

func (p *oneTapLinkCallbackPhase) plan() (kernel.CommandPlan, error) {
	if p == nil || p.registry == nil || p.original == (identity.Command{}) {
		return kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "onetap-link-declaration", nil }})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.grant.IssuedAt, Action: oneTapLinkCallbackAudit, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: oneTapCallbackSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": oneTapCallbackSubject,
			"aggregate.id": b.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "standard"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, kernel.OneTapLinkCallbackOperation(), oneTapCallbackSubject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	feature, proof, lifecycle := p.registration(), p.grant.Grant, oneTapLinkCallbackLifecycle()
	return kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &feature, SubjectType: oneTapCallbackSubject,
		Capability: &proof, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: oneTapLinkCallbackAudit, SchemaVersion: 1, Required: true,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: p.service.start.config().AuditRetentionPolicyVersion,
			RetentionClass: "standard", BindingDigest: digest}}}, nil
}

func (p *oneTapLinkCallbackPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || plan.Feature == nil || *plan.Feature != p.registration() || plan.SubjectType != oneTapCallbackSubject ||
		plan.Capability == nil || plan.Lifecycle == nil || *plan.Lifecycle != oneTapLinkCallbackLifecycle() || len(plan.Audits) != 1 ||
		plan.CommandCounters != nil || plan.RiskEvidence != nil || plan.OTP != nil || plan.Delivery != nil || plan.CapabilityIssuance != nil {
		return identity.ForbiddenError{}
	}
	return p.ValidateOneTapExplicitLinkConsumption(c, *plan.Capability)
}

func (p *oneTapLinkCallbackPhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || c != p.original {
		return identity.ForbiddenError{}
	}
	return p.ValidateFeatureCommand(c, plan)
}

// ValidateOneTapExplicitLinkConsumption binds the original session, its CSRF
// token and the one-use link grant to the same user and flow.
func (p *oneTapLinkCallbackPhase) ValidateOneTapExplicitLinkConsumption(c identity.Command, proof kernel.CapabilityPlan) error {
	if p == nil || p.service == nil || p.link == nil || c == (identity.Command{}) || proof != p.grant.Grant || (c != p.original && (p.execution == nil || c != p.command)) {
		return identity.ForbiddenError{}
	}
	f, ok := c.Feature()
	bearer, hasBearer := c.SessionToken()
	if !ok || f.Binding != p.binding || f.Operation != kernel.OneTapLinkCallbackOperation() || !hasBearer ||
		!p.service.start.linkPossesses(f.Binding.TenantID, bearer, p.link.csrf, p.link.observed) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oneTapLinkCallbackPhase) checkBrowser(now, observed time.Time) error {
	if !rpUTCTime(now) || !rpUTCTime(observed) || now.Before(observed) || !now.Before(observed.Add(20*time.Second)) ||
		!now.Before(p.grant.Grant.ExpiresAt) || !now.Before(p.link.validUntil) ||
		p.browser.CheckProvider(now, p.browserSpec.Transaction.Binding, p.service.start.selected, p.cookie) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// requireSession fences the frozen original session through its live owners.
// Before the link the actor credential is fenced too; after it the kernel
// checks the exact successor epoch instead.
func (p *oneTapLinkCallbackPhase) requireSession(ctx context.Context, w kernel.Work, c identity.Command, predecessor bool) error {
	if err := w.RequireActiveDirectoryAuthority(ctx, p, p.sessionDirectory); err != nil {
		return err
	}
	if predecessor {
		if _, err := w.RequireActiveCredential(ctx, p, p.actor); err != nil {
			return err
		}
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, p.policy); err != nil {
		return err
	}
	if err := sessionpg.RequireSession(ctx, w, p.service.start.link.session.Repository, p.link.observed); err != nil {
		return err
	}
	if _, err := mfapg.RequireOneTapExplicitLinkFactors(ctx, w, p, c, p.factorVersion); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	lifetime, err := p.link.observed.LifetimeAcross(now)
	if err != nil || !lifetime.Fresh {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *oneTapLinkCallbackPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.original {
		return identity.ForbiddenError{}
	}
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.registration() {
		return identity.ForbiddenError{}
	}
	start := p.service.start
	if err := start.requireProviderAuthority(ctx, w); err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, p.directory); err != nil {
		return err
	}
	if err := p.requireSession(ctx, w, c, true); err != nil {
		return err
	}
	if err := start.requirePreAuth(ctx, w, p.browser); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	// The issuance clock stamped the read start and the browser flow.
	at, err := preAuthDeadlineInstant(p.browserSpec.Transaction.Binding, now, p.readStarted)
	if err != nil {
		return err
	}
	if err := p.checkBrowser(at, p.readStarted); err != nil {
		return err
	}
	p.authenticatedAt = now
	return nil
}

type oneTapLinkCallbackAdmission struct {
	owner    *oneTapLinkCallbackPhase
	risk     risk.AuthenticationAdmission
	observed time.Time
}

func (a *oneTapLinkCallbackAdmission) Check(ctx context.Context) error {
	if a == nil || a.owner == nil || ctx == nil {
		return identity.ForbiddenError{}
	}
	now := a.owner.service.start.config().Issuance.Clock.Now().UTC()
	if err := a.owner.checkBrowser(now, a.observed); err != nil {
		return err
	}
	return a.risk.CheckAt(ctx, now)
}

func (a *oneTapLinkCallbackAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	return a.owner.generate(ctx, generation, a.risk)
}

func (p *oneTapLinkCallbackPhase) riskInputs() (risk.Context, risk.Subject) {
	network := ""
	if p.request.Network.IsValid() {
		network = p.request.Network.Unmap().String()
	}
	key := p.service.start.config().IntentKey
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-onetap-link-callback-risk-v1\x00"))
	_, _ = mac.Write(p.service.profile[:])
	return risk.Context{Tenant: string(p.binding.TenantID), Operation: risk.Action(p.binding.OperationID), Attempt: string(p.binding.CommandID)},
		risk.Subject{Network: network, Device: p.request.Device, IdentifierDigest: hex.EncodeToString(mac.Sum(nil))}
}

func (p *oneTapLinkCallbackPhase) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if c != p.original || p.authenticatedAt.IsZero() {
		return nil, identity.ForbiddenError{}
	}
	scope, subject := p.riskInputs()
	start := p.service.start
	result, err := start.config().Risk.Evaluation.Evaluate(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing, Subject: subject,
		Attribution: &risk.DecisionAttribution{CommandID: p.binding.CommandID, CorrelationID: p.binding.CommandID, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(p.binding.ActorID)},
			Subject: identity.SecurityAuthenticationAttempt, SubjectID: string(p.binding.CommandID)}})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	admission, err := start.custody.Prepare(ctx, result, scope, subject)
	if err != nil {
		return nil, err
	}
	a := &oneTapLinkCallbackAdmission{owner: p, risk: admission, observed: p.readStarted}
	return a, a.Check(ctx)
}

func (*oneTapLinkCallbackPhase) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (p *oneTapLinkCallbackPhase) outputAAD(generation uint64) (envelope.Context, error) {
	if p == nil || p.service == nil || generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	f, ok := p.original.Feature()
	if !ok {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return oneTapEnvelopeContext("identity-oauth-onetap-link-callback-output-v1", struct {
		Original    rpStoredBinding
		Callback    identity.FeatureCommandSpec
		GrantDigest [32]byte
		Generation  uint64
	}{rpStoredBinding(p.grant.Original), f, p.grant.CiphertextDigest, generation})
}

func (p *oneTapLinkCallbackPhase) validUntil(provider, observed time.Time) time.Time {
	until := provider
	for _, limit := range [...]time.Time{observed.Add(20 * time.Second), p.browserSpec.Transaction.Binding.ExpiresAt, p.grant.Grant.ExpiresAt, p.link.validUntil} {
		if limit.Before(until) {
			until = limit
		}
	}
	return until.UTC().Truncate(time.Microsecond)
}

// linkChange proposes the new provider account for the session's own user.
// The account and its credential take the callback command's ID, so a retry
// of the same command can never produce a second account.
func (p *oneTapLinkCallbackPhase) linkChange(issuer, subject string, state identity.AccountLinkState) identity.AccountLinkChange {
	b := p.binding
	account := identity.Account{ID: identity.AccountID(b.CommandID), TenantID: b.TenantID, UserID: b.UserID,
		Provider: p.service.start.selected.ProviderID, Issuer: issuer, Subject: subject, Version: 1}
	method := identity.LoginMethod{Credential: identity.CredentialRef{ID: identity.CredentialID(account.ID), TenantID: account.TenantID,
		UserID: account.UserID, Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 1}, AccountID: account.ID, Usable: true}
	return identity.AccountLinkChange{Mode: identity.AccountLinkExplicit, Account: account, Method: &method,
		ExpectedUserVersion: state.Access.User.Version, ExpectedSocialLinkVersion: state.SocialLinkVersion, ExpectedCredentialVersion: state.CredentialVersion}
}

func (p *oneTapLinkCallbackPhase) generate(ctx context.Context, generation uint64, admission risk.AuthenticationAdmission) ([]byte, error) {
	if p.authenticatedAt.IsZero() || p.generated != 0 {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	start := p.service.start
	c := start.config()
	verified, err := p.service.validator.validate(ctx, onetap.ProviderBoundAdapterBinding{
		Transaction: p.browser, Expected: p.browserSpec.Transaction.Binding, Cookie: p.cookie,
	}, p.submitted)
	if err != nil {
		var failure *onetap.Error
		if errors.As(err, &failure) && failure.Kind() == onetap.Unavailable {
			return nil, identity.UnavailableError{}
		}
		return nil, identity.ForbiddenError{}
	}
	retained, err := verified.Original()
	i := verified.Identity()
	if err != nil || retained != p.browserSpec || i.ProviderID() != start.selected.ProviderID || i.Issuer() != c.Provider.Profile().Issuer || i.Subject() == "" {
		return nil, identity.ForbiddenError{}
	}
	until := p.validUntil(i.EvidenceExpiresAt(), p.readStarted)
	probe := p.linkChange(i.Issuer(), i.Subject(), identity.AccountLinkState{})
	state, err := start.directory.GetAccountLinkState(ctx, identity.AccountLinkQuery{Account: probe.Account, Mode: identity.AccountLinkExplicit})
	if err != nil {
		return nil, err
	}
	// Only a previously unseen subject links, and only from the actor's own
	// current credential epoch; the kernel rechecks both under locks.
	if state.RecordVersion != 0 || state.SubjectOwner != nil || state.SocialLinkVersion != 1 || state.CredentialVersion != p.actor.CredentialAuthorityVersion {
		return nil, identity.ForbiddenError{}
	}
	change := p.linkChange(i.Issuer(), i.Subject(), state)
	now := c.Issuance.Clock.Now().UTC()
	if err := p.checkBrowser(now, p.readStarted); err != nil {
		return nil, err
	}
	if err := admission.CheckAt(ctx, now); err != nil {
		return nil, err
	}
	if !until.After(now) {
		return nil, identity.ForbiddenError{}
	}
	if _, err := kernel.OneTapExplicitLinkField(kernel.OneTapExplicitLinkIntent{Change: change, ActorCredential: p.actor, ValidUntil: until}); err != nil {
		return nil, err
	}
	wire, err := start.sealOneTap(ctx, aad, oneTapLinkCallbackOutput{Schema: 1, Change: change, ValidUntil: until, ProviderExpiresAt: i.EvidenceExpiresAt(),
		ReadStarted: p.readStarted, Admission: signinStoredAdmission(admission.Prepared())}, 64<<10)
	if err != nil {
		return nil, err
	}
	p.generated = generation
	return wire, nil
}

func (p *oneTapLinkCallbackPhase) restore(ctx context.Context, generation uint64, wire []byte) (*oneTapLinkCallbackExecution, identity.Command, error) {
	deny := func() (*oneTapLinkCallbackExecution, identity.Command, error) {
		return nil, identity.Command{}, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, identity.Command{}, err
	}
	var stored oneTapLinkCallbackOutput
	if err := p.service.start.openOneTap(ctx, aad, wire, 64<<10, &stored); err != nil {
		return nil, identity.Command{}, err
	}
	b, c := p.binding, p.service.start.config()
	change := stored.Change
	if stored.Schema != 1 || !rpUTCTime(stored.ReadStarted) || !rpUTCTime(stored.ProviderExpiresAt) || stored.ReadStarted.Before(p.grant.IssuedAt) ||
		!stored.ValidUntil.Equal(p.validUntil(stored.ProviderExpiresAt, stored.ReadStarted)) || change.Method == nil ||
		change.Account.Issuer != c.Provider.Profile().Issuer || change.Account.Subject == "" {
		return deny()
	}
	expected := p.linkChange(change.Account.Issuer, change.Account.Subject, identity.AccountLinkState{SocialLinkVersion: change.ExpectedSocialLinkVersion,
		CredentialVersion: change.ExpectedCredentialVersion, Access: identity.AccountAccessSnapshot{User: identity.User{Version: change.ExpectedUserVersion}}})
	if !reflect.DeepEqual(expected, change) {
		return deny()
	}
	intent := kernel.OneTapExplicitLinkIntent{Change: change, ActorCredential: p.actor, ValidUntil: stored.ValidUntil}
	field, err := kernel.OneTapExplicitLinkField(intent)
	if err != nil {
		return deny()
	}
	f, _ := p.original.Feature()
	f.Fields = append(f.Fields, field)
	command, err := identity.NewFeatureSessionCommand(f, p.request.Session)
	if err != nil || f.Binding != b {
		return deny()
	}
	scope, subject := p.riskInputs()
	admission, err := p.service.start.custody.Restore(ctx, risk.PreparedAuthenticationAdmission(stored.Admission), scope, subject)
	if err != nil {
		return nil, identity.Command{}, err
	}
	return &oneTapLinkCallbackExecution{intent: intent, admission: admission, readStarted: stored.ReadStarted, generation: generation, digest: sha256.Sum256(wire)}, command, nil
}

func (p *oneTapLinkCallbackPhase) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	a := &oneTapLinkCallbackAdmission{owner: p, risk: p.execution.admission, observed: p.execution.readStarted}
	return a, a.Check(ctx)
}

func (p *oneTapLinkCallbackPhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if c != p.original {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	execution, command, err := p.restore(ctx, generation, wire)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	p.execution, p.command = execution, command
	plan, err := p.plan()
	return command, plan, err
}

func (p *oneTapLinkCallbackPhase) checkCurrent(ctx context.Context, w kernel.Work) error {
	if err := p.service.start.requireProviderAuthority(ctx, w); err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, p.directory); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	// The browser read and the risk scope were stamped on the application
	// clock; judge them at the latest of database time and those stamps.
	at, err := preAuthDeadlineInstant(p.browserSpec.Transaction.Binding, now, p.execution.readStarted, p.execution.admission.Prepared().Scope.Now)
	if err != nil {
		return err
	}
	if err := p.checkBrowser(at, p.execution.readStarted); err != nil {
		return err
	}
	return p.execution.admission.CheckAt(ctx, at)
}

// ApplyFeature fences the original session and known-empty MFA, reserves the
// exact link flow for this command, links the account through the kernel's
// collision policy, consumes the flow and erases the grant custody, all in
// this one Work. No session is issued.
func (p *oneTapLinkCallbackPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if p.execution == nil || c != p.command {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	digest := sha256.Sum256(wire)
	clear(wire)
	if digest != p.execution.digest || generation != p.execution.generation {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.checkCurrent(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireSession(ctx, w, c, true); err != nil {
		return identity.FeatureReceipt{}, err
	}
	consumption, err := w.OneTapExplicitLinkConsumption(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if consumption.Command != p.binding || consumption.Plan != p.grant.Grant {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	start := p.service.start
	cfg := start.config()
	use := sessionpg.PreAuthUse{Command: p.binding, Fingerprint: consumption.Fingerprint, Generation: consumption.Generation}
	if err := sessionpg.ReserveOneTapLinkPreAuth(ctx, w, cfg.Session, p.browser, start.selected, use); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := start.directory.ApplyOneTapExplicitLink(ctx, w, p, c, p.execution.intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := sessionpg.FinalizeOneTapLinkPreAuth(ctx, w, cfg.Session, p.browser, start.selected, use); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := start.eraseOneTapLinkCallbackGrant(ctx, w, p, c, p.grant); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = p.generated == generation
	return identity.FeatureReceipt{Operation: kernel.OneTapLinkCallbackOperation(), BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *oneTapLinkCallbackPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.execution == nil || c != p.command {
		return identity.ForbiddenError{}
	}
	if err := p.checkCurrent(ctx, w); err != nil {
		return err
	}
	return p.requireSession(ctx, w, c, false)
}

// RecoverParticipant reports this callback's own durable evidence: only the
// committed link callback erases a link flow's grant custody.
func (p *oneTapLinkCallbackPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, _, err := w.FeatureScope(p)
	if err != nil || feature != p.registration() || b.ValidateFor(kernel.OneTapLinkCallbackOperation()) != nil {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	flow, _ := base64.RawURLEncoding.Strict().DecodeString(b.RecordID)
	start, _ := base64.RawURLEncoding.Strict().DecodeString(b.CorrelationID)
	if len(flow) != 16 || len(start) != 16 {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, `SELECT erased_at IS NOT NULL FROM `+rpQuotedSchema(p.service.start.config().Schema)+`.onetap_callback_grants
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_command_id=$3 AND origin_operation=$4`, string(b.TenantID), flow, start, oneTapStartOperationID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	var erased bool
	if rows.Scan(&erased) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if erased {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

var _ kernel.OneTapExplicitLinkContributor = (*oneTapLinkCallbackPhase)(nil)
var _ kernel.FeatureAdmissionPreparationContributor = (*oneTapLinkCallbackPhase)(nil)
