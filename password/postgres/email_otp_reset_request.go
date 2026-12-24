package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"reflect"
	"slices"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type emailOTPResetSource struct {
	service *EmailOTPResetService
	flow    session.PreAuthTransaction
	input   otppg.EmailPasswordResetSendInput
	origin  password.EmailOTPResetGrantSpec
	lookup  bool
}

type emailOTPResetDelivery struct {
	prepared                        otppg.PreparedEmailPasswordResetSend
	inputWire, codeWire, hiddenWire []byte
}

func (p *resetRequestPhase) requestEvent() string {
	if p.emailOTP() != nil {
		return "otp.password-reset.requested.v1"
	}
	return "password.reset.requested.v1"
}

func (p *resetRequestPhase) requestFactors(ctx context.Context, w kernel.Work, c identity.Command, user identity.UserID) (mfa.FactorAuthority, error) {
	if selected := p.emailOTP(); selected != nil {
		return mfapg.RequireEmailOTPResetRequestPreparationSelected(ctx, w, p, c, user, selected.service.config.FactorProfiles)
	}
	return mfapg.RequireEmailRecoveryRequestPreparation(ctx, w, p, c, user)
}

func (p *resetRequestPhase) captureEmailOTPResetInput(ctx context.Context, binding identity.CommandBinding, now time.Time) error {
	s := p.emailOTP()
	if s == nil {
		return password.ErrPasswordWork
	}
	input, err := s.service.codes.CaptureInput(ctx, binding, s.flow, p.selected.recipient, kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{GlobalAuthorityID: p.service.config().GlobalAuthorityID, TenantID: binding.TenantID}, GlobalVersion: p.selected.global, TenantVersion: p.selected.tenant}, p.selected.credential.Credential.ID, now, p.selected.origin.ExpiresAt)
	if err != nil {
		return err
	}
	_, until, browser, err := input.Timeline()
	if err != nil {
		return err
	}
	until = until.UTC().Truncate(time.Second)
	if !until.After(now) {
		return identity.ForbiddenError{}
	}
	// Signed capability instants are seconds. The challenge may not outlive
	// this genuinely issued capability, even when the flow has subsecond time.
	input, err = s.service.codes.CaptureInput(ctx, binding, s.flow, p.selected.recipient, kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{GlobalAuthorityID: p.service.config().GlobalAuthorityID, TenantID: binding.TenantID}, GlobalVersion: p.selected.global, TenantVersion: p.selected.tenant}, p.selected.credential.Credential.ID, now, until)
	if err != nil {
		return err
	}
	p.selected.origin.ExpiresAt = until
	s.input = input
	s.origin = password.EmailOTPResetGrantSpec{Reset: p.selected.origin, FlowID: identity.PreAuthTransactionID(binding.AnonymousFlowID), ChallengeID: binding.CommandID, VerificationVersion: p.selected.recipient.Verification.Version, PolicyVersion: binding.PolicyVersion, BrowserBinding: browser}
	_, err = s.service.profile.Payload(s.origin)
	return err
}

func (p *resetRequestPhase) emailOTPSourceAAD(binding identity.CommandBinding, generation uint64, profile string) (envelope.Context, error) {
	selected := p.emailOTP()
	if selected == nil || generation == 0 || binding.ValidateFor(identity.OTPPasswordResetRequestOperation()) != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	frame, err := json.Marshal(struct {
		Binding       identity.CommandBinding
		Generation    uint64
		Configuration [32]byte
	}{binding, generation, selected.service.configuration})
	defer clear(frame)
	if err != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": profile, "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *resetRequestPhase) generateEmailOTPResetDelivery(ctx context.Context, generation uint64) (out resetRequestDelivery, err error) {
	spec, ok := p.original.Feature()
	s := p.emailOTP()
	if !ok || s == nil || p.selected.recipient.Suppressed {
		return out, password.ErrPasswordWork
	}
	artifacts := &emailOTPResetDelivery{}
	artifacts.inputWire, err = s.service.codes.CheckpointInput(ctx, s.input, generation)
	if err != nil {
		return out, err
	}
	artifacts.codeWire, err = s.service.codes.Prepare(ctx, p.original, s.input, generation)
	if err != nil {
		return out, err
	}
	payload, err := s.service.profile.Payload(s.origin)
	if err != nil {
		return out, err
	}
	out.issuance, err = p.service.issuer.PrepareOTPPasswordResetRecipient(ctx, spec.Binding, p.selected.origin.UserID, payload)
	if err != nil {
		return out, err
	}
	aad, err := p.emailOTPSourceAAD(spec.Binding, generation, "identity-email-otp-reset-hidden-proof-v1")
	if err != nil {
		return out, err
	}
	out.issuanceWire, err = p.runtime.delivery.codec.CheckpointPreparation(ctx, out.issuance, generation, func(ctx context.Context, index uint16, token []byte) error {
		if index != 0 || len(artifacts.hiddenWire) != 0 || len(token) < 32 || len(token) > 4096 {
			return password.ErrPasswordWork
		}
		proof, err := capability.ParseProof(string(token), capability.DefaultLimits())
		if err != nil {
			return password.ErrPasswordWork
		}
		defer func() {
			//glippy:ignore context/no-background -- deferred proof erasure must survive caller cancellation; this synchronous no-op performs no I/O.
			_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}()
		grant, err := p.service.verifier.Verify(ctx, proof, capability.Purpose(identity.OTPPasswordResetOperation().OperationID), p.service.config().Issuer.Audience)
		if err != nil || s.service.profile.Authorize(grant, s.origin, grantInstant(time.Now().UTC(), grant)) != nil {
			return identity.ForbiddenError{}
		}
		sealed, err := p.service.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: token, KeyReference: p.service.config().ActiveEnvelopeKeyID, Context: aad})
		if err != nil {
			return password.ErrPasswordWork
		}
		artifacts.hiddenWire, err = sealed.MarshalBinary()
		return err
	})
	if err != nil || len(artifacts.hiddenWire) == 0 {
		return resetRequestDelivery{}, password.ErrPasswordWork
	}
	out.selection = artifacts
	return out, nil
}

func (d resetRequestDelivery) deliveryPlan() (kernel.DeliveryPlan, error) {
	if selected := d.emailOTP(); selected != nil {
		return selected.prepared.Plan()
	}
	return d.delivery.Plan()
}

func (d resetRequestDelivery) stageDelivery(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, delivery *deliverypg.Contributor) error {
	if selected := d.emailOTP(); selected != nil {
		return selected.prepared.Persist(ctx, w, owner, command)
	}
	return delivery.Stage(ctx, w, d.delivery)
}

type emailOTPStoredOrigin struct {
	Reset                              resetRecipientOrigin
	FlowID                             identity.PreAuthTransactionID
	ChallengeID                        identity.CommandID
	VerificationVersion, PolicyVersion uint64
	BrowserBinding                     [32]byte
}

func storeEmailOTPOrigin(s password.EmailOTPResetGrantSpec) emailOTPStoredOrigin {
	return emailOTPStoredOrigin{resetRecipientOrigin(s.Reset), s.FlowID, s.ChallengeID, s.VerificationVersion, s.PolicyVersion, s.BrowserBinding}
}

func (s emailOTPStoredOrigin) original() password.EmailOTPResetGrantSpec {
	return password.EmailOTPResetGrantSpec{Reset: password.ResetGrantSpec(s.Reset), FlowID: s.FlowID, ChallengeID: s.ChallengeID, VerificationVersion: s.VerificationVersion, PolicyVersion: s.PolicyVersion, BrowserBinding: s.BrowserBinding}
}

type emailOTPStoredSubject risk.Subject

// Only this native authenticated output carries hidden proof ciphertext. The
// upstream issuance checkpoint is staging-only and never read for bearer bytes.
type emailOTPStoredSource struct {
	Schema                          uint8
	Spec                            identity.FeatureCommandSpec
	Subject                         emailOTPStoredSubject
	Selection                       resetStoredRequestOutput
	Origin                          emailOTPStoredOrigin
	InputWire, CodeWire, HiddenWire []byte
}

func (p *resetRequestPhase) sealEmailOTPResetSource(ctx context.Context, generation uint64, s resetRequestSelection, admission risk.AuthenticationAdmission, artifacts resetRequestDelivery) ([]byte, error) {
	spec, ok := p.original.Feature()
	if !ok {
		return nil, password.ErrPasswordWork
	}
	selected := p.emailOTP()
	if selected == nil {
		return nil, password.ErrPasswordWork
	}
	aad, err := p.emailOTPSourceAAD(spec.Binding, generation, "identity-email-otp-reset-source-v1")
	if err != nil {
		return nil, err
	}
	r := s.recipient
	stored := emailOTPStoredSource{Schema: 1, Spec: spec, Subject: emailOTPStoredSubject(p.subject), Selection: resetStoredRequestOutput{Schema: 1, Recipient: resetStoredRecipient{Query: resetStoredRecipientQuery(r.Query), Suppressed: r.Suppressed, User: r.User, Identifier: r.Identifier, Verification: r.Verification, UserAuthorityVersion: r.UserAuthorityVersion, IdentifierAuthorityVersion: r.IdentifierAuthorityVersion, CredentialAuthorityVersion: r.CredentialAuthorityVersion}, Credential: resetStoredCredential(s.credential), Enabled: s.enabled, Origin: resetRecipientOrigin(s.origin), Global: s.global, Tenant: s.tenant, Admission: resetStoredAdmission(admission.Prepared()), IssuanceWire: artifacts.issuanceWire}}
	if !r.ObservedAt.IsZero() {
		stored.Selection.Recipient.ObservedAtTime = r.ObservedAt.Format(time.RFC3339Nano)
	}
	if !r.Suppressed {
		delivered := artifacts.emailOTP()
		if delivered == nil {
			return nil, password.ErrPasswordWork
		}
		stored.Origin = storeEmailOTPOrigin(selected.origin)
		stored.InputWire, stored.CodeWire, stored.HiddenWire = delivered.inputWire, delivered.codeWire, delivered.hiddenWire
		plan, err := artifacts.issuance.Plan()
		if err != nil {
			return nil, err
		}
		stored.Selection.Issuance = resetStoredRequestIssuance{Contributor: plan.Contributor, ResetRecipientUserID: plan.ResetRecipientUserID, Grants: make([]signupStoredGrant, len(plan.Grants))}
		for i, grant := range plan.Grants {
			stored.Selection.Issuance.Grants[i] = signupStoredGrant(grant)
		}
	}
	plain, err := json.Marshal(stored)
	defer clear(plain)
	if err != nil || len(plain) > maximumResetOutput-4096 {
		return nil, password.ErrPasswordWork
	}
	sealed, err := p.service.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.config().ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	return sealed.MarshalBinary()
}

func (p *resetRequestPhase) restoreEmailOTPResetSource(ctx context.Context, generation uint64, wire []byte) (*resetRequestExecution, error) {
	spec, ok := p.original.Feature()
	cookie, possession := p.original.PreAuthCookie()
	selected := p.emailOTP()
	if ctx == nil || !ok || !possession || selected == nil || len(wire) == 0 || len(wire) > maximumResetOutput {
		return nil, password.ErrPasswordWork
	}
	aad, err := p.emailOTPSourceAAD(spec.Binding, generation, "identity-email-otp-reset-source-v1")
	if err != nil {
		return nil, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	plain, err := p.service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > maximumResetOutput-4096 {
		return nil, password.ErrPasswordWork
	}
	var stored emailOTPStoredSource
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&stored) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, password.ErrPasswordWork
	}
	canonical, err := json.Marshal(stored)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) || stored.Schema != 1 || stored.Spec.Binding != spec.Binding || stored.Spec.Operation != identity.OTPPasswordResetRequestOperation() {
		return nil, password.ErrPasswordWork
	}
	// Same-request retries must retain every original keyed field; a dedicated
	// source lookup has no fields and recovers them only from authenticated AAD.
	if len(spec.Fields) != 0 && !reflect.DeepEqual(spec, stored.Spec) {
		return nil, password.ErrPasswordWork
	}
	original := p.original
	if selected.lookup {
		original, err = identity.NewFeaturePreAuthCommand(stored.Spec, cookie)
		if err != nil {
			return nil, password.ErrPasswordWork
		}
		p.original = original
	}
	out := stored.Selection
	r := out.Recipient
	recipient := kernel.RecipientRecord{Query: kernel.RecipientQuery(r.Query), Suppressed: r.Suppressed, User: r.User, Identifier: r.Identifier, Verification: r.Verification, UserAuthorityVersion: r.UserAuthorityVersion, IdentifierAuthorityVersion: r.IdentifierAuthorityVersion, CredentialAuthorityVersion: r.CredentialAuthorityVersion}
	if r.ObservedAtTime != "" {
		recipient.ObservedAt, err = time.Parse(time.RFC3339Nano, r.ObservedAtTime)
	}
	if err != nil || out.Schema != 1 || out.Global == 0 || out.Tenant == 0 || recipient.Validate() != nil || recipient.Query.TenantID != spec.Binding.TenantID || recipient.Query.UserID != "" || recipient.Query.Kind != identity.IdentifierEmail || recipient.Query.Eligibility != kernel.RecipientVerified || out.Captcha != nil || len(out.DeliveryWire) != 0 {
		return nil, password.ErrPasswordWork
	}
	if p.canonical != "" && p.canonical != recipient.Query.CanonicalValue {
		return nil, password.ErrPasswordWork
	}
	p.canonical = recipient.Query.CanonicalValue
	p.subject = risk.Subject(stored.Subject)
	scope := risk.Context{Tenant: string(spec.Binding.TenantID), Operation: risk.Action(spec.Binding.OperationID), Attempt: string(spec.Binding.CommandID)}
	var admission risk.AuthenticationAdmission
	if !selected.lookup {
		admission, err = p.runtime.custody.Restore(ctx, risk.PreparedAuthenticationAdmission(out.Admission), scope, p.subject)
		if err != nil {
			return nil, password.ErrPasswordWork
		}
	}
	selection := resetRequestSelection{recipient: recipient, credential: kernel.CredentialAdmission(out.Credential), enabled: out.Enabled, origin: password.ResetGrantSpec(out.Origin), global: out.Global, tenant: out.Tenant}
	e := &resetRequestExecution{selected: selection, admission: admission, generation: generation, outputDigest: sha256.Sum256(wire), command: original}
	if recipient.Suppressed {
		if selection.credential != (kernel.CredentialAdmission{}) || selection.enabled || selection.origin != (password.ResetGrantSpec{}) || stored.Origin != (emailOTPStoredOrigin{}) || out.Issuance.Contributor != (kernel.ContributorDescriptor{}) || out.Issuance.ResetRecipientUserID != "" || len(out.Issuance.Grants) != 0 || len(out.IssuanceWire) != 0 || len(stored.InputWire) != 0 || len(stored.CodeWire) != 0 || len(stored.HiddenWire) != 0 {
			return nil, password.ErrPasswordWork
		}
		return e, nil
	}
	origin := stored.Origin.original()
	o := origin.Reset
	if o != selection.origin || o.OriginCommandID != spec.Binding.CommandID || origin.ChallengeID != spec.Binding.CommandID || string(origin.FlowID) != spec.Binding.AnonymousFlowID || origin.PolicyVersion != spec.Binding.PolicyVersion || origin.VerificationVersion != recipient.Verification.Version || o.TenantID != spec.Binding.TenantID || o.UserID != recipient.User.ID || o.CredentialID != selection.credential.Credential.ID || o.CredentialVersion != selection.credential.Credential.Version || o.UserAuthorityVersion != recipient.UserAuthorityVersion || o.CredentialAuthorityVersion != recipient.CredentialAuthorityVersion || o.IdentifierID != recipient.Identifier.ID || o.IdentifierVersion != recipient.Identifier.Version || o.FactorVersion == 0 || o.CallbackURL != selected.service.config.CallbackURL || selection.credential.Credential.Validate(o.TenantID, o.UserID) != nil || selection.credential.UserAuthorityVersion != recipient.UserAuthorityVersion || selection.credential.IdentifierAuthorityVersion != recipient.IdentifierAuthorityVersion || selection.credential.CredentialAuthorityVersion != recipient.CredentialAuthorityVersion || len(stored.HiddenWire) == 0 {
		return nil, password.ErrPasswordWork
	}
	if _, err := selected.service.profile.Payload(origin); err != nil {
		return nil, password.ErrPasswordWork
	}
	input, err := selected.service.codes.RestoreInput(ctx, spec.Binding, generation, stored.InputWire)
	if err != nil {
		return nil, err
	}
	_, until, browser, err := input.Timeline()
	if err != nil || until != o.ExpiresAt || browser != origin.BrowserBinding {
		return nil, password.ErrPasswordWork
	}
	flow, err := input.OriginalBrowser()
	if err != nil {
		return nil, err
	}
	code, err := selected.service.codes.Restore(ctx, original, input, generation, stored.CodeWire)
	if err != nil {
		return nil, err
	}
	plan := kernel.CapabilityIssuancePlan{Contributor: out.Issuance.Contributor, ResetRecipientUserID: out.Issuance.ResetRecipientUserID, Grants: make([]kernel.CapabilityPlan, len(out.Issuance.Grants))}
	for i, grant := range out.Issuance.Grants {
		plan.Grants[i] = kernel.CapabilityPlan(grant)
	}
	if len(plan.Grants) != 1 || plan.ResetRecipientUserID != o.UserID || p.service.issuer.ValidateCapabilityIssuance(spec.Binding, plan) != nil {
		return nil, password.ErrPasswordWork
	}
	issue, err := p.runtime.delivery.codec.RestorePreparation(ctx, spec.Binding, generation, plan, out.IssuanceWire)
	if err != nil {
		return nil, err
	}
	selected.input, selected.flow, selected.origin = input, flow, origin
	e.artifacts = resetRequestDelivery{issuance: issue, selection: &emailOTPResetDelivery{prepared: code, hiddenWire: slices.Clone(stored.HiddenWire)}}
	return e, nil
}
