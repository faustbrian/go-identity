package passwordpostgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func (s *EmailOTPResetService) issuedSource(ctx context.Context, tenant identity.TenantID, caller authorization.DecisionContext, flow otp.SendFlow, sourceID identity.CommandID) (*resetRequestPhase, error) {
	if caller.Validate() != nil || caller.Request.Subject.Kind != authorization.SubjectServiceAccount || caller.Request.Tenant != authorization.TenantID(tenant) || caller.Request.Action != "identity.otp.password-reset" {
		return nil, identity.ForbiddenError{}
	}
	original, err := s.readOriginalBrowser(ctx, tenant, flow, "")
	if err != nil {
		return nil, err
	}
	f, _ := original.Bindings()
	_, _, cookie, _ := flow.Bindings()
	p := &resetRequestPhase{service: s.base, runtime: s.runtime, selection: &emailOTPResetSource{service: s, flow: original, lookup: true}}
	coordinator, _, err := s.base.requestCoordinator(p)
	if err != nil {
		return nil, err
	}
	op := identity.OTPPasswordResetRequestOperation()
	q := identity.RecoveryQuery{CommandID: sourceID, TenantID: tenant, AnonymousFlowID: string(f.Binding.ID), ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: op.OperationID}
	queryCaller := caller.Clone()
	queryCaller.PolicyRevision = authorization.Revision(s.base.config().Coordinator.QueryPolicy.PolicyVersion)
	queryCaller.Request.Action = authorization.Action(q.OperationID)
	queryCaller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(q.AnonymousFlowID)}
	// Ciphertext alone is not issue permission: pending output must never
	// supply a hidden capability to a consuming command.
	result, err := coordinator.RecoverFeatureCommand(ctx, q, queryCaller)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != op {
		return nil, identity.ForbiddenError{}
	}
	wire, generation, err := coordinator.QueryFeaturePreparation(ctx, q, queryCaller, p.registration(), p)
	defer clear(wire)
	if err != nil {
		return nil, err
	}
	binding := identity.CommandBinding{CommandID: sourceID, TenantID: tenant, AnonymousFlowID: q.AnonymousFlowID, ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.base.config().PolicyID, PolicyVersion: s.runtime.config.RequestKeys.Policy.PolicyVersion, CorrelationID: string(sourceID)}
	p.original, err = identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op}, cookie)
	if err != nil {
		return nil, err
	}
	p.execution, err = p.restoreEmailOTPResetSource(ctx, generation, wire)
	if err != nil {
		return nil, err
	}
	if p.execution.selected.recipient.Suppressed || p.execution.artifacts.emailOTP() == nil {
		return nil, identity.ForbiddenError{}
	}
	return p, nil
}

func (s *EmailOTPResetService) hiddenProof(ctx context.Context, source *resetRequestPhase) (capability.Proof, capability.Grant, uint32, error) {
	bad := func(err error) (capability.Proof, capability.Grant, uint32, error) {
		return capability.Proof{}, capability.Grant{}, 0, err
	}
	if source == nil || source.execution == nil {
		return bad(password.ErrPasswordWork)
	}
	selected, artifacts := source.emailOTP(), source.execution.artifacts.emailOTP()
	if selected == nil || artifacts == nil || !selected.lookup {
		return bad(password.ErrPasswordWork)
	}
	spec, _ := source.original.Feature()
	aad, err := source.emailOTPSourceAAD(spec.Binding, source.execution.generation, "identity-email-otp-reset-hidden-proof-v1")
	if err != nil {
		return bad(err)
	}
	sealed, err := envelope.ParseEnvelope(artifacts.hiddenWire)
	if err != nil {
		return bad(password.ErrPasswordWork)
	}
	plain, err := s.base.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) < 32 || len(plain) > 4096 {
		return bad(identity.ForbiddenError{})
	}
	proof, err := capability.ParseProof(string(plain), capability.DefaultLimits())
	if err != nil {
		return bad(identity.ForbiddenError{})
	}
	grant, original, replayVersion, err := s.base.issuer.ReadIssuanceOrigin(ctx, s.base.pool, proof, capability.Purpose(identity.OTPPasswordResetOperation().OperationID))
	if err != nil || original != spec.Binding.CommandID || s.profile.Authorize(grant, selected.origin, grantInstant(time.Now().UTC(), grant)) != nil {
		//glippy:ignore context/no-background -- proof erasure must survive caller cancellation; this synchronous no-op performs no I/O.
		_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		return bad(identity.ForbiddenError{})
	}
	return proof, grant, replayVersion, nil
}

// PasswordReset is a new logical submission. The server allocates command and
// attempt identities only after original source/browser/hidden-proof validation.
// Code, capability and browser are never verified or consumed as separate
// workflows: their consuming owners enlist with the existing password/session
// effects in the original coordinator Work. After ambiguity use returned Recovery,
// never resubmit this method to repeat password preparation or code comparison.
func (s *EmailOTPResetService) PasswordReset(ctx context.Context, r otp.PasswordResetRequest) (out otp.PasswordResetResult, err error) {
	if ctx == nil || s == nil || s.base == nil || r.Validate() != nil {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.base.config().Repository.MaximumDuration)
	defer stop()
	entered := false
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
			if entered {
				out.Outcome = identity.CommitOutcomeUnknown
				err = identity.UnknownCommitError{CommandID: out.CommandID}
			}
		}
	}()
	source, err := s.issuedSource(ctx, r.TenantID, r.Caller, r.Flow, r.SendCommandID)
	if err != nil {
		return out, fmt.Errorf("email OTP reset source: %w", err)
	}
	proof, grant, replayVersion, err := s.hiddenProof(ctx, source)
	if err != nil {
		return out, fmt.Errorf("email OTP reset original proof: %w", err)
	}
	defer func() {
		//glippy:ignore context/no-background -- deferred proof erasure must survive caller cancellation; this synchronous no-op performs no I/O.
		_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	}()
	selectedSource, artifacts := source.emailOTP(), source.execution.artifacts.emailOTP()
	if selectedSource == nil || artifacts == nil {
		return out, password.ErrPasswordWork
	}
	origin := selectedSource.origin
	c := s.base.config()
	store, err := s.codes.NewEmailPasswordResetContributor()
	if err != nil {
		return out, err
	}
	completion := &emailOTPResetCompletion{service: s, origin: origin, flow: selectedSource.flow, otp: store}
	p := &resetCompletionPhase{profile: s.base.profile, origin: origin.Reset, grant: grant, screening: c.Screening, collectReset: c.CollectReset, verifier: s.base.verifier, crypto: s.base.crypto, envelopeKey: c.ActiveEnvelopeKeyID, configuration: s.configuration, riskConfig: c.Risk, subject: risk.Subject{Network: r.Network, Device: r.Device}, selection: completion}
	caller := r.Caller.Clone()
	if caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != "" {
		return out, identity.ForbiddenError{}
	}
	caller.Request.Resource.ID = authorization.ResourceID(origin.Reset.UserID)
	if err := s.base.selectResetCompletion(ctx, p, caller); err != nil {
		return out, fmt.Errorf("email OTP reset current recipient: %w", err)
	}
	selected := source.execution.selected
	if p.directory.GlobalVersion != selected.global || p.directory.TenantVersion != selected.tenant {
		return out, identity.ForbiddenError{}
	}
	material, err := s.base.repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: r.TenantID, SubjectID: origin.Reset.UserID})
	if err != nil {
		return out, err
	}
	authority := material.Authority()
	p.intent = kernel.CredentialResetIntent{Replacement: kernel.CredentialReplacementIntent{Credential: authority.Credential, ExpectedUserVersion: authority.User.Version, ExpectedAuthorityVersion: authority.AuthorityVersion}, ExpectedEnabled: authority.Enabled}
	fields, err := kernel.CredentialResetFields(p.intent)
	if err != nil {
		return out, err
	}
	op := identity.OTPPasswordResetOperation()
	id, err := identity.NewCommandID()
	if err != nil {
		return out, identity.UnavailableError{}
	}
	_, _, cookie, _ := r.Flow.Bindings()
	binding := identity.CommandBinding{CommandID: id, TenantID: r.TenantID, UserID: origin.Reset.UserID, ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(origin.Reset.CredentialID), PolicyID: c.PolicyID, PolicyVersion: c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(id)}
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, r.NewPassword, proof, r.Code, cookie)
	if err != nil {
		return out, err
	}
	codeAuthority := otppg.AttemptAuthority{Directory: p.directory, Credential: authority.Credential, UserAuthorization: p.userAuthorization, UserAuthorityVersion: p.recipient.UserAuthorityVersion, IdentifierAuthorityVersion: p.recipient.IdentifierAuthorityVersion, CredentialAuthorityVersion: p.recipient.CredentialAuthorityVersion}
	p.original, completion.plan, err = artifacts.prepared.PrepareConfirmation(ctx, s.base.pool, input, s.config.AttemptKeyVersion, codeAuthority)
	if err != nil {
		return out, fmt.Errorf("email OTP reset original attempt: %w", err)
	}
	p.consumption, err = s.base.issuer.PrepareOTPPasswordResetConsumption(ctx, p.original, replayVersion)
	if err != nil {
		return out, fmt.Errorf("email OTP reset consumption: %w", err)
	}
	if err := p.originalIntent(p.intent, time.Now().UTC()); err != nil {
		return out, err
	}
	coordinator, registry, err := s.base.completionCoordinator(p)
	if err != nil {
		return out, err
	}
	p.declaration, err = resetServiceAuditDeclaration(binding, op, registry.Descriptors(), "credential", authority.Credential.Version, authority.Credential.Version+1, origin.Reset.IssuedAt)
	if err != nil {
		return out, err
	}
	p.declaration.Capability, p.declaration.OTP = &p.consumption, &completion.plan
	p.declaration.Lifecycle.EventType = "password.reset.v1"
	plan, err := coordinator.PrepareFeaturePreparationPlan(p.original, p.declaration)
	if err != nil {
		return out, err
	}
	codePlan := completion.plan
	out.CommandID = id
	out.Recovery, err = otp.NewPasswordResetRecovery(otp.CheckRecoveryBindings{SendCommandID: r.SendCommandID, Attempt: otp.AttemptRecoveryIdentity{CommandID: id, TenantID: r.TenantID, AttemptID: otp.AttemptID(codePlan.AttemptID), Fingerprint: otp.AttemptFingerprint(base64.RawURLEncoding.EncodeToString(codePlan.AttemptFingerprint[:])), FingerprintKeyVersion: codePlan.FingerprintKeyVersion}, ExpectedVersion: codePlan.ExpectedVersion, DigestKeyVersion: codePlan.DigestKeyVersion, ScopeDigest: codePlan.ScopeDigest})
	if err != nil {
		return otp.PasswordResetResult{}, err
	}
	entered = true
	result, err := coordinator.ExecutePreparedFeature(ctx, p.original, plan)
	return emailOTPResetReceipt(out, result, origin.Reset, err)
}

func emailOTPResetReceipt(out otp.PasswordResetResult, result identity.CommandResult, original password.ResetGrantSpec, err error) (otp.PasswordResetResult, error) {
	out.Outcome = result.Outcome
	if result.Outcome == identity.CommitOutcomeCommitted {
		op := identity.OTPPasswordResetOperation()
		binding := result.Binding
		if binding.CommandID != out.CommandID || binding.ValidateFor(op) != nil || binding.TenantID != original.TenantID || binding.UserID != original.UserID || binding.RecordID != string(original.CredentialID) || result.Feature == nil || result.Feature.Operation != op || original.CredentialVersion == 0 || original.CredentialVersion == ^uint64(0) || result.Feature.BeforeVersion != original.CredentialVersion || result.Feature.AfterVersion != original.CredentialVersion+1 || original.CredentialAuthorityVersion == 0 || original.CredentialAuthorityVersion == ^uint64(0) {
			return otp.PasswordResetResult{}, identity.UnavailableError{}
		}
		out.CredentialID, out.CredentialVersion, out.CredentialAuthorityVersion, out.SessionsRevoked = original.CredentialID, result.Feature.AfterVersion, original.CredentialAuthorityVersion+1, true
	}
	return out, err
}

// RecoverPasswordReset observes the exact retained original consuming plan and
// receipt without code, password, hidden-proof decryption, comparison, hashing,
// consumption or redelivery. The original source/browser and current disclosure
// policy remain required; consumed or expired execution authority is not renewed.
func (s *EmailOTPResetService) RecoverPasswordReset(ctx context.Context, r otp.PasswordResetRecoveryRequest) (out otp.PasswordResetResult, err error) {
	if ctx == nil || s == nil || s.base == nil {
		return out, password.ErrPasswordWork
	}
	bindings, err := r.Recovery.Bindings()
	if err != nil || bindings.Attempt.TenantID != r.TenantID {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.base.config().Repository.MaximumDuration)
	defer stop()
	source, err := s.issuedSource(ctx, r.TenantID, r.Caller, r.Flow, bindings.SendCommandID)
	if err != nil {
		return out, err
	}
	selectedSource := source.emailOTP()
	if selectedSource == nil {
		return out, password.ErrPasswordWork
	}
	origin := selectedSource.origin
	store, err := s.codes.NewEmailPasswordResetContributor()
	if err != nil {
		return out, err
	}
	p := &resetCompletionPhase{selection: &emailOTPResetCompletion{service: s, origin: origin, otp: store}}
	coordinator, _, err := s.base.completionCoordinator(p)
	if err != nil {
		return out, err
	}
	caller := r.Caller.Clone()
	if caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != "" {
		return out, identity.ForbiddenError{}
	}
	caller.PolicyRevision = authorization.Revision(s.base.config().Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Resource.ID = authorization.ResourceID(origin.Reset.UserID)
	q := identity.RecoveryQuery{CommandID: bindings.Attempt.CommandID, TenantID: r.TenantID, UserID: origin.Reset.UserID, ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: caller.Request.Subject.Kind, OperationID: identity.OTPPasswordResetOperation().OperationID, RecordID: string(origin.Reset.CredentialID)}
	fingerprint, err := base64.RawURLEncoding.Strict().DecodeString(string(bindings.Attempt.Fingerprint))
	defer clear(fingerprint)
	if err != nil || len(fingerprint) != 32 {
		return out, password.ErrPasswordWork
	}
	expected := kernel.OTPAttemptPlan{AttemptID: string(bindings.Attempt.AttemptID), AttemptFingerprint: [32]byte(fingerprint), FingerprintKeyVersion: bindings.Attempt.FingerprintKeyVersion, ChallengeID: string(bindings.SendCommandID), ScopeDigest: bindings.ScopeDigest, DigestKeyVersion: bindings.DigestKeyVersion, ExpectedVersion: bindings.ExpectedVersion, Mode: kernel.OTPConsume}
	result, err := coordinator.RecoverOTPFeatureCommand(ctx, q, expected, caller)
	out.CommandID, out.Recovery = q.CommandID, r.Recovery
	return emailOTPResetReceipt(out, result, origin.Reset, err)
}

var _ otp.PasswordResetService = (*EmailOTPResetService)(nil)
