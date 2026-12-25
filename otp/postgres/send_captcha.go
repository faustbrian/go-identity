package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SendCaptchaConfig explicitly selects one-use CAPTCHA for the public anonymous
// pre-auth email OTP send. SendConfig.Risk must select OTP send CAPTCHA and own
// genuine counted/audited admission. SendConfig.Coordinator must name an
// explicit QueryPolicy with the admission policy's version: CAPTCHA issuance
// reads its own journal back under it, and no other policy substitutes. Repository must retain matching issuance
// custody. Issuer.Executor must be nil; the service supplies the sole native
// executor. Borrowed callbacks must obey cancellation, retain no provider
// response and be concurrency-safe; this configuration owns no IO.
type SendCaptchaConfig struct {
	ConfigurationID string
	Repository      *riskpg.Repository
	Issuer          risk.CaptchaEvidenceIssuerConfig
}

// Format hides verifier configuration and retained keys.
func (SendCaptchaConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.SendCaptchaConfig(redacted)"))
}

// MarshalJSON rejects implicit composition export.
func (SendCaptchaConfig) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// MarshalText rejects implicit composition export.
func (SendCaptchaConfig) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// LogValue redacts verifier configuration and retained keys.
func (SendCaptchaConfig) LogValue() slog.Value {
	return slog.StringValue("otp.postgres.SendCaptchaConfig(redacted)")
}

func freezeSendCaptcha(c SendCaptchaConfig) (*SendCaptchaConfig, error) {
	if !sendConfigurationText(c.ConfigurationID) || c.Repository == nil || c.Issuer.Executor != nil ||
		!slices.Contains(c.Repository.FeatureOperations(), riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow)) {
		return nil, ErrInvalidConfiguration
	}
	if _, err := risk.NewCaptchaEvidenceCustody(c.Issuer); err != nil {
		return nil, ErrInvalidConfiguration
	}
	c.Issuer.Keys = slices.Clone(c.Issuer.Keys)
	c.Issuer.Hostnames = slices.Clone(c.Issuer.Hostnames)
	c.Issuer.Origins = slices.Clone(c.Issuer.Origins)
	if c.Issuer.ScoreThreshold != nil {
		threshold := *c.Issuer.ScoreThreshold
		c.Issuer.ScoreThreshold = &threshold
	}
	return &c, nil
}

// NewSendServiceWithCaptcha selects required one-use CAPTCHA for the public
// anonymous pre-auth email OTP send, the delivery-pumping surface. Ordinary
// Send and SendWithLocales fail closed; use SendWithCaptcha. Install the risk
// CAPTCHA issuance/use histories too. Construction performs no IO or callbacks.
// Session, phone, email verification and first-password sends are not selected.
func NewSendServiceWithCaptcha(pool *database.Pool, c SendConfig, crypto *envelope.Service, captcha SendCaptchaConfig) (*SendService, error) {
	frozen, err := freezeSendCaptcha(captcha)
	if err != nil {
		return nil, err
	}
	return buildSendService(pool, c, crypto, nil, nil, nil, frozen)
}

// SendWithCaptcha borrows a bounded provider response for this call only. Only
// the acknowledged original generation verifies it, for issued and suppressed
// (absent-recipient) sends alike; its one-use evidence commits atomically with
// the send. A same-key retry restores that preparation and never repeats
// provider work, evidence or delivery. Errors never fall back to ordinary Send.
func (s *SendService) SendWithCaptcha(ctx context.Context, r otp.SendRequest, token []byte) (otp.SendResult, error) {
	return s.SendWithLocalesAndCaptcha(ctx, r, nil, token)
}

// SendWithLocalesAndCaptcha is SendWithCaptcha with SendWithLocales display
// selection. Empty locales keeps the configured language chain.
func (s *SendService) SendWithLocalesAndCaptcha(ctx context.Context, r otp.SendRequest, locales []string, token []byte) (otp.SendResult, error) {
	if ctx == nil || s == nil || s.owner == nil || s.owner.store == nil || s.owner.store.send == nil || s.owner.store.sendCaptcha == nil || s.coordinator == nil ||
		len(token) == 0 || len(token) > 8192 || r.Validate() != nil {
		return otp.SendResult{}, ErrInvalidCommand
	}
	kind, _, _, err := r.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction || r.UserID != "" || r.Channel != otp.ChannelEmail || r.Purpose != otp.PurposeSignin {
		return otp.SendResult{}, ErrInvalidCommand
	}
	borrowed := slices.Clone(token)
	defer clear(borrowed)
	owner := *s.owner
	owner.captcha = &sendCaptchaInvocation{token: borrowed, pool: s.pool, coordinator: s.coordinatorConfig}
	if len(locales) != 0 {
		owner.requestLocales, err = publicSendLocaleSelection(s.owner.store.send.locales, locales)
		if err != nil {
			return otp.SendResult{}, err
		}
	}
	invocation, err := s.withPublicSendLocaleOwner(&owner)
	if err != nil {
		return otp.SendResult{}, err
	}
	return invocation.send(ctx, r, nil)
}

// CAPTCHA issuance reads its journal back under an explicit query policy of
// the admission policy's version; no admission policy substitutes for it.
func requireSendCaptchaQueryPolicy(c SendConfig) error {
	admission := c.Coordinator.AdmissionPolicy
	if admission == nil {
		admission = &c.RequestKeys.Policy
	}
	if c.Coordinator.QueryPolicy == nil || c.Coordinator.QueryPolicy.PolicyVersion == 0 || c.Coordinator.QueryPolicy.PolicyVersion != admission.PolicyVersion {
		return ErrInvalidConfiguration
	}
	return nil
}

// CaptchaRejected reports whether err is this service's definite provider
// rejection: nothing committed and the idempotency key is admitted again at
// once, so the client may retry it with a new provider response.
func (s *SendService) CaptchaRejected(err error) bool {
	var refused kernel.PreparationRefusedError
	return s != nil && s.owner != nil && s.owner.store != nil && s.owner.store.sendCaptcha != nil && errors.As(err, &refused)
}

// Invocation-local provider input. Never retained in custody or output.
type sendCaptchaInvocation struct {
	token       []byte
	caller      authorization.DecisionContext
	pool        *database.Pool
	coordinator kernel.CoordinatorConfig
}

type storedSendCaptchaPlan kernel.CaptchaEvidencePlan

// Token-free signed custody lives only inside the original encrypted output.
// Restore authenticates it through the risk owner, never as caller assertions.
type sendCaptchaCheckpoint struct {
	Plan   storedSendCaptchaPlan
	Fields []identity.FeatureField
}

// Verify the borrowed token during original admission, before the generation
// start marker, so no provider answer can make the send's key unusable. A
// provider rejection is a definite ForbiddenError; an outage or unknown
// executor result is a retryable UnavailableError. Suppressed sends are
// verified, counted and audited identically.
func (a *authenticationSendAdmission) admitCaptcha(ctx context.Context) error {
	p := a.owner
	if p.captcha == nil || len(p.captcha.token) == 0 {
		return ErrInvalidCommand
	}
	verdict := &sendCaptchaVerdict{}
	spec, _ := a.original.Feature()
	b := spec.Binding
	original := a.original
	if isSuppressedSend(original) {
		var err error
		if _, original, err = p.suppressedInput(ctx, a.original); err != nil {
			return err
		}
	}
	_, native, err := p.store.originalPreparedSend(ctx, original)
	if err != nil {
		return err
	}
	pre, err := native.preauth.Bindings()
	if err != nil || b.UserID != "" || spec.Operation.SubjectRequirement != identity.FeatureSubjectAnonymousFlow || b.AnonymousFlowID != string(pre.Binding.ID) || pre.Binding.Intent.TenantID != b.TenantID {
		return ErrInvalidCommand
	}
	// Commit the original nonce and consuming command without retaining the
	// cookie, destination or provider response in CAPTCHA custody.
	fingerprint := sha256.Sum256([]byte("identity-otp-send-captcha-v1\x00" + p.store.sendCaptcha.ConfigurationID + "\x00" + string(b.CommandID) + "\x00" + string(pre.Binding.Intent.Nonce[:])))
	input := risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: b.AnonymousFlowID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(fingerprint[:])}
	flow, err := risk.NewFlowContext(input)
	if err != nil {
		return err
	}
	// One fresh identity per admission attempt scopes velocity and names the
	// CAPTCHA issuance, so every same-key retry is counted and verified
	// separately. The signed issuance later authenticates this attempt scope.
	attempt, err := identity.NewCommandID()
	if err != nil || attempt == b.CommandID {
		return identity.UnavailableError{}
	}
	request := sendCaptchaRiskRequest(a.original, a.dimensions, attempt)
	var use risk.CaptchaEvidenceUse
	read := false
	result, err := p.evaluation.EvaluateOTPSendWithCaptcha(ctx, request, flow, b.CommandID, func(call context.Context, c risk.Context) (risk.CaptchaEvidenceUse, error) {
		if c.Tenant != request.Context.Tenant || c.Operation != request.Context.Operation || c.Attempt != request.Context.Attempt {
			return risk.CaptchaEvidenceUse{}, ErrInvalidCommand
		}
		var e error
		use, e = p.issueSendCaptcha(call, b, attempt, input, flow, verdict)
		read = e == nil
		return use, e
	})
	if identity.CallerCause(ctx) != nil {
		verdict.outage = true
	}
	var admission risk.AuthenticationAdmission
	if err == nil && read && *verdict == (sendCaptchaVerdict{}) {
		// The response verified and was issued, so a Deny or Throttle is
		// the risk policy's own definite refusal, not a CAPTCHA failure.
		if refusal := sendRiskRefusal(result.Decision); refusal != nil {
			return refusal
		}
	}
	if err == nil {
		// A failed read evaluates to a denial, so Prepare refuses it here.
		admission, err = p.custody.Prepare(ctx, result, request.Context, request.Subject)
	}
	if err != nil {
		return verdict.classify(err)
	}
	checkpoint, err := p.sendCaptchaCheckpoint(a.original, use)
	if err != nil || checkpoint.Plan.IssuanceCommandID != string(attempt) {
		return ErrInvalidCommand
	}
	a.admission, a.captcha = admission, checkpoint
	return nil
}

// What one issuance attempt observed. Only a provider answer with a definite
// non-solved outcome is a rejection; errors and transient outcomes are outages.
type sendCaptchaVerdict struct{ rejected, outage, unknown bool }

func (v *sendCaptchaVerdict) classify(err error) error {
	switch {
	case v.rejected && !v.outage:
		// Definite and pre-start: the kernel releases this attempt's lease.
		return kernel.PreparationRefusedError{}
	case v.rejected || v.outage || v.unknown:
		return identity.UnavailableError{}
	default:
		return err
	}
}

func captchaOutage(o risk.CaptchaObservation, err error) bool {
	return risk.CaptchaDenialOutage(o, err)
}

func (p *authenticationSendContributor) issueSendCaptcha(ctx context.Context, b identity.CommandBinding, attempt identity.CommandID, input risk.FlowContextInput, flow risk.FlowContext, verdict *sendCaptchaVerdict) (risk.CaptchaEvidenceUse, error) {
	var zero risk.CaptchaEvidenceUse
	c := p.captcha
	caller := c.caller.Clone()
	if caller.Validate() != nil || string(caller.Request.Tenant) != string(b.TenantID) || string(caller.Request.Subject.ID) != string(b.ActorID) || caller.Request.Subject.Kind != b.ActorKind || c.coordinator.AdmissionPolicy == nil || c.coordinator.QueryPolicy == nil {
		return zero, ErrInvalidCommand
	}
	// CAPTCHA issuance is a distinct operation governed by the current
	// coordinator admission policy, never the send's request-key action.
	caller.PolicyRevision = authorization.Revision(c.coordinator.AdmissionPolicy.PolicyVersion)
	caller.Request.Action = authorization.Action(riskpg.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return zero, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return zero, err
	}
	coordinator := c.coordinator
	if coordinator.QueryPolicy == nil {
		return zero, ErrInvalidConfiguration
	}
	selected := p.store.sendCaptcha
	executor, err := riskpg.NewCaptchaExecutor(riskpg.CaptchaExecutorConfig{Executor: riskpg.ExecutorConfig{Pool: c.pool, Repository: selected.Repository, Audit: audits, Lifecycle: lifecycle, Coordinator: coordinator, Caller: caller, PolicyID: b.PolicyID, RetentionPolicyVersion: 1}, Flow: input})
	if err != nil {
		return zero, err
	}
	config := selected.Issuer
	config.Executor = executor
	issuer, err := risk.NewCaptchaEvidenceIssuer(config)
	if err != nil {
		return zero, err
	}
	// The attempt's fresh issuance: a same-key retry with a corrected token
	// never conflicts with a rejected attempt.
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(attempt), Flow: flow}, c.token)
	if err != nil {
		return zero, err
	}
	// The issuer reports every post-verification denial with its provider
	// observation and cause, for callback and secret verifiers alike.
	observed := false
	issued, err := issuer.IssueObserving(ctx, intent, c.token, func(o risk.CaptchaObservation, cause error) {
		observed = true
		if captchaOutage(o, cause) {
			verdict.outage = true
		} else {
			verdict.rejected = true
		}
	})
	switch {
	case ctx.Err() != nil:
		verdict.outage = true
		return zero, risk.ErrEvidenceUnavailable
	case issued.Outcome == risk.EvidenceDenied:
		// A denial before verification (for example a replayed response)
		// is definite too.
		verdict.rejected = verdict.rejected || !observed
		return zero, risk.ErrEvidenceUnavailable
	case err != nil || issued.Outcome != risk.EvidenceCommitted || issued.Evidence.Reference == (risk.CaptchaEvidenceRef{}):
		verdict.unknown = true
		return zero, risk.ErrEvidenceUnavailable
	}
	return issuer.PrepareUse(ctx, intent, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: flow, Reference: issued.Evidence.Reference})
}

func (p *authenticationSendContributor) sendCaptchaCheckpoint(original identity.Command, use risk.CaptchaEvidenceUse) (*sendCaptchaCheckpoint, error) {
	spec, ok := original.Feature()
	if !ok || p.store.sendCaptcha == nil {
		return nil, ErrInvalidCommand
	}
	mapped, plan, err := riskpg.MapCaptchaUseOTPSend(use, original)
	if err != nil || p.store.sendCaptcha.Repository.ValidateCaptchaUseCommand(mapped, plan) != nil {
		return nil, ErrInvalidCommand
	}
	if plan.IssuanceCommandID == string(spec.Binding.CommandID) {
		return nil, ErrInvalidCommand
	}
	generated, _ := mapped.Feature()
	base, fields, err := splitSendCaptchaFields(generated.Fields)
	if err != nil || len(fields) == 0 || !reflect.DeepEqual(base, spec.Fields) {
		return nil, ErrInvalidCommand
	}
	return &sendCaptchaCheckpoint{Plan: storedSendCaptchaPlan(plan), Fields: fields}, nil
}

// Partition by the reserved captcha namespace, keeping each part's order.
// Feature commands order fields canonically, so position carries no meaning;
// callers compare the original part exactly and the risk owner authenticates
// the complete CAPTCHA part.
func splitSendCaptchaFields(fields []identity.FeatureField) ([]identity.FeatureField, []identity.FeatureField, error) {
	var base, captcha []identity.FeatureField
	for _, field := range fields {
		if sendCaptchaField(field) {
			captcha = append(captcha, field)
		} else {
			base = append(base, field)
		}
	}
	return base, captcha, nil
}

func sendCaptchaField(f identity.FeatureField) bool {
	return f.Name == "captcha" || strings.HasPrefix(f.Name, "captcha.")
}

// Attach the retained checkpoint to the restored final command and plan. The
// risk owner authenticates the signed use against the exact command.
func (p *authenticationSendContributor) withSendCaptcha(command identity.Command, plan kernel.CommandPlan, checkpoint *sendCaptchaCheckpoint) (identity.Command, kernel.CommandPlan, error) {
	fail := func() (identity.Command, kernel.CommandPlan, error) {
		return identity.Command{}, kernel.CommandPlan{}, ErrInvalidCommand
	}
	if p.store.sendCaptcha == nil {
		if checkpoint != nil {
			return fail()
		}
		return command, plan, nil
	}
	spec, ok := command.Feature()
	cookie, preauth := command.PreAuthCookie()
	if !ok || !preauth || checkpoint == nil || len(checkpoint.Fields) == 0 || len(spec.Fields)+len(checkpoint.Fields) > 128 || plan.CaptchaEvidence != nil {
		return fail()
	}
	if base, fields, err := splitSendCaptchaFields(spec.Fields); err != nil || len(fields) != 0 || len(base) != len(spec.Fields) {
		return fail()
	}
	for _, field := range checkpoint.Fields {
		if !sendCaptchaField(field) {
			return fail()
		}
	}
	spec.Fields = append(slices.Clone(spec.Fields), checkpoint.Fields...)
	attached, err := identity.NewFeaturePreAuthCommand(spec, cookie)
	if err != nil {
		return fail()
	}
	evidence := kernel.CaptchaEvidencePlan(checkpoint.Plan)
	if evidence.IssuanceCommandID == string(spec.Binding.CommandID) || p.store.sendCaptcha.Repository.ValidateCaptchaUseCommand(attached, evidence) != nil {
		return fail()
	}
	plan.CaptchaEvidence = &evidence
	risk := p.store.sendCaptcha.Repository.Descriptor()
	contributors := slices.Clone(plan.Contributors)
	if plan.Delivery != nil {
		if len(contributors) == 0 || contributors[len(contributors)-1] != plan.Delivery.Contributor {
			return fail()
		}
		contributors = slices.Insert(contributors, len(contributors)-1, risk)
	} else {
		contributors = append(contributors, risk)
	}
	plan.Contributors = contributors
	return attached, plan, nil
}

// Remove exactly what withSendCaptcha attached, after the risk owner has
// authenticated it, so the original Send owners see their unchanged projection.
func (p *authenticationSendContributor) withoutSendCaptcha(command identity.Command, plan kernel.CommandPlan) (identity.Command, kernel.CommandPlan, []identity.FeatureField, error) {
	fail := func() (identity.Command, kernel.CommandPlan, []identity.FeatureField, error) {
		return identity.Command{}, kernel.CommandPlan{}, nil, ErrInvalidCommand
	}
	spec, ok := command.Feature()
	if !ok {
		return fail()
	}
	base, fields, err := splitSendCaptchaFields(spec.Fields)
	if err != nil {
		return fail()
	}
	if p.store.sendCaptcha == nil {
		if len(fields) != 0 || plan.CaptchaEvidence != nil {
			return fail()
		}
		return command, plan, nil, nil
	}
	if len(fields) == 0 || plan.CaptchaEvidence == nil {
		return fail()
	}
	if plan.CaptchaEvidence.IssuanceCommandID == string(spec.Binding.CommandID) || p.store.sendCaptcha.Repository.ValidateCaptchaUseCommand(command, *plan.CaptchaEvidence) != nil {
		return fail()
	}
	risk := p.store.sendCaptcha.Repository.Descriptor()
	position := len(plan.Contributors) - 1
	if plan.Delivery != nil {
		position--
	}
	if position < 0 || plan.Contributors[position] != risk {
		return fail()
	}
	plan.Contributors = slices.Delete(slices.Clone(plan.Contributors), position, position+1)
	plan.CaptchaEvidence = nil
	spec.Fields = base
	bare, err := sendCommandWithBearer(spec, command)
	if err != nil {
		return fail()
	}
	return bare, plan, fields, nil
}

// The executed command must carry exactly the retained original checkpoint.
func (p *authenticationSendContributor) requireSendCaptcha(a *authenticationSendAdmission, fields []identity.FeatureField) error {
	if p.store.sendCaptcha == nil {
		if a.captcha != nil || len(fields) != 0 {
			return ErrInvalidCommand
		}
		return nil
	}
	if a.captcha == nil || len(fields) == 0 || !reflect.DeepEqual(a.captcha.Fields, fields) {
		return ErrInvalidCommand
	}
	return nil
}

// Closed bounded frame around the ordinary admission output. Only a selected
// owner reads or writes it; either profile refuses the other's output.
func encodeSendCaptchaOutput(base []byte, checkpoint *sendCaptchaCheckpoint) ([]byte, error) {
	if checkpoint == nil || len(checkpoint.Fields) == 0 || len(checkpoint.Fields) > 64 {
		return nil, ErrInvalidCommand
	}
	stored, err := json.Marshal(checkpoint)
	if err != nil || len(stored) > 32768 || len(base) > maximumSendOutput-65536 {
		clear(stored)
		return nil, ErrInvalidCommand
	}
	defer clear(stored)
	out := binary.BigEndian.AppendUint32([]byte("IOAC1"), uint32(len(stored))) // #nosec G115 -- stored is at most 32768 bytes, checked above
	out = append(out, stored...)
	return append(out, base...), nil
}

func decodeSendCaptchaOutput(plain []byte) ([]byte, *sendCaptchaCheckpoint, error) {
	if len(plain) < 9 || !bytes.HasPrefix(plain, []byte("IOAC1")) {
		return nil, nil, ErrInvalidCommand
	}
	size := int(binary.BigEndian.Uint32(plain[5:9]))
	if size < 2 || size > 32768 || len(plain) < 9+size {
		return nil, nil, ErrInvalidCommand
	}
	stored := plain[9 : 9+size]
	var checkpoint sendCaptchaCheckpoint
	decoder := json.NewDecoder(bytes.NewReader(stored))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&checkpoint) != nil || decoder.More() {
		return nil, nil, ErrInvalidCommand
	}
	canonical, err := json.Marshal(checkpoint)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, stored) || len(checkpoint.Fields) == 0 || len(checkpoint.Fields) > 64 {
		return nil, nil, ErrInvalidCommand
	}
	for _, field := range checkpoint.Fields {
		if !sendCaptchaField(field) {
			return nil, nil, ErrInvalidCommand
		}
	}
	return bytes.Clone(plain[9+size:]), &checkpoint, nil
}

// The selected CAPTCHA send scopes velocity to one admission attempt while
// attribution keeps the consuming send command.
func sendCaptchaRiskRequest(base identity.Command, dims sendInitiationRisk, attempt identity.CommandID) risk.EvaluateRequest {
	request := sendRiskRequest(base, dims)
	request.Context.Attempt = string(attempt)
	attribution := *request.Attribution
	attribution.SubjectID = string(attempt)
	request.Attribution = &attribution
	return request
}

// The retained admission is authenticated against its own attempt: the
// signed issuance identity of the checkpoint, never another attempt's scope.
func (p *authenticationSendContributor) retainedRiskScope(original identity.Command, checkpoint *sendCaptchaCheckpoint) (risk.Context, error) {
	scope := sendRiskScope(original)
	if p.store.sendCaptcha == nil {
		if checkpoint != nil {
			return risk.Context{}, ErrInvalidCommand
		}
		return scope, nil
	}
	if checkpoint == nil {
		return risk.Context{}, ErrInvalidCommand
	}
	attempt, err := identity.ParseCommandID(checkpoint.Plan.IssuanceCommandID)
	if err != nil || string(attempt) == scope.Attempt {
		return risk.Context{}, ErrInvalidCommand
	}
	scope.Attempt = string(attempt)
	return scope, nil
}

func sendRiskRequest(base identity.Command, dims sendInitiationRisk) risk.EvaluateRequest {
	spec, _ := base.Feature()
	kind := audit.ActorSystem
	if spec.Binding.ActorKind == authorization.SubjectUser {
		kind = audit.ActorHuman
	}
	scope := sendRiskScope(base)
	return risk.EvaluateRequest{Context: scope, Subject: sendRiskSubject(dims), Phase: risk.NonIssuing, Attribution: &risk.DecisionAttribution{CommandID: spec.Binding.CommandID, CorrelationID: identity.CommandID(spec.Binding.CorrelationID), Actor: audit.ActorInput{Kind: kind, ID: string(spec.Binding.ActorID)}, Subject: identity.SecurityAuthenticationAttempt, SubjectID: scope.Attempt}}
}

// ReleasesRefusedPreparation opts only the selected anonymous pre-auth sends
// into releasing an unstarted lease after a definite CAPTCHA refusal, so a
// corrected provider response may reuse the same idempotency key at once.
func (p *authenticationSendContributor) ReleasesRefusedPreparation(op identity.FeatureOperation) bool {
	return p != nil && p.store != nil && p.store.sendCaptcha != nil &&
		(op == issuanceOperation(identity.FeatureSubjectAnonymousFlow) || op == suppressedSendOperation(identity.FeatureSubjectAnonymousFlow))
}

var _ kernel.FeatureAdmissionReleaseContributor = (*authenticationSendContributor)(nil)
