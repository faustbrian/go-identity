package mfapostgres

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// EmailChangeFactorSource borrows the explicitly selected active-TOTP issuer's
// original evidence and signing trust. It owns no transaction, store, retry or
// goroutine. Prepare authenticates original evidence; the registered email
// participant must fence current authority and consume it in protected Work.
//
// The same source type also serves an organization owner action selected by
// NewOrganizationActionFactorSource; each source consumes only its one action.
type EmailChangeFactorSource struct {
	trust     actionFactorTrust
	source    *FactorVerificationSource
	validator *auth.AuthorityAuthenticator
	action    string
	// kind selects the issuing step-up's proofs, storage and factor fences.
	kind factorProofKind
}

// actionFactorTrust is the issuing step-up's frozen evidence trust.
type actionFactorTrust struct {
	issuer, environment, audience string
	keys                          map[string]ed25519.PublicKey
}

const emailChangeAction = "identity.email.change-request"

// EmailChangeFactorAdmission retains authenticated original factor custody,
// not permission to mutate an email. Zero denies. Copies cannot renew proof
// age, change its factor/session/action, or bypass protected consumption.
type EmailChangeFactorAdmission struct {
	custody func() emailChangeFactorCustody
}

type emailChangeFactorCustody struct {
	action        string
	record        factorVerificationRecord
	use           auth.ReauthenticationUse
	sessionFactor session.MFAAuthentication
	kind          factorProofKind
}

func emailChangeSessionFactor(original session.Session, use auth.ReauthenticationUse, organizationAction bool) (session.MFAAuthentication, error) {
	b, err := original.Bindings()
	if err != nil || string(b.TenantID) != use.ProofUse.Tenant || string(b.UserID) != use.ProofUse.Subject || b.SessionID != use.SessionID || b.Version != use.SessionVersion || b.Authentication.Kind != session.AuthenticationVerified {
		return session.MFAAuthentication{}, identity.ForbiddenError{}
	}
	factor := original.MFAAuthentication()
	if factor != (session.MFAAuthentication{}) {
		m, err := factor.Bindings()
		if err != nil || !actionSessionMethodAdmitted(m.Method, organizationAction) {
			return session.MFAAuthentication{}, identity.ForbiddenError{}
		}
	}
	return factor, nil
}

// actionSessionMethodAdmitted reports whether a session completed by method
// may carry the action. Email change keeps its TOTP and recovery-code
// sessions. An organization owner action admits any completed TOTP, OTP or
// security-key session, whatever factor its fresh proof uses, and refuses
// recovery-code sessions.
func actionSessionMethodAdmitted(method string, organizationAction bool) bool {
	if organizationAction {
		return method == "totp" || method == "otp" || method == "security-key"
	}
	return method == "totp" || method == "recovery-code"
}

// NewEmailChangeFactorSource selects only identity.email.change-request from
// an issuer configured with EmailChange. Construction is IO-free. The caller
// retains pool/issuer lifetime; authentication owns the existing signed frame.
// Its authority authenticator accepts at most32 retained keys (authentication's
// copyAuthorityKeys bound); a larger issuer ring cannot select this consumer.
func NewEmailChangeFactorSource(stepup *TOTPActiveStepUpService) (*EmailChangeFactorSource, error) {
	return newActionFactorSource(stepup, emailChangeAction)
}

// NewOrganizationActionFactorSource selects one organization owner action
// (identity.organization.archive, restore, delete or owner-transfer) from an
// issuer whose OrganizationActions include it. It is the fresh
// credential-specific reauthentication of a TOTP-enrolled owner: a one-use
// proof bound to that action, the acting user and the session. Construction
// is IO-free; install OrganizationActionFactorMigrationSource before use.
func NewOrganizationActionFactorSource(stepup *TOTPActiveStepUpService, action auth.Purpose) (*EmailChangeFactorSource, error) {
	if !organizationStepUpAction(action) {
		return nil, invalidAuthority()
	}
	return newActionFactorSource(stepup, string(action))
}

// NewOrganizationActionOTPFactorSource is NewOrganizationActionFactorSource
// for an OTP-enrolled owner: the one-use proof comes from an OTP step-up
// whose OrganizationActions include action, and it is read, fenced and
// consumed in the OTP proof storage. It accepts no TOTP proof, and the TOTP
// source accepts no OTP proof. Construction is IO-free; install
// OTPOrganizationActionFactorMigrationSource before use.
func NewOrganizationActionOTPFactorSource(stepup *OTPActiveStepUpService, action auth.Purpose) (*EmailChangeFactorSource, error) {
	if !otpOrganizationStepUpAction(action) || stepup == nil || stepup.state == nil {
		return nil, invalidAuthority()
	}
	state := stepup.state
	if !slices.Contains(state.config.OrganizationActions, action) || state.shared == nil || len(state.config.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	source, err := NewOTPFactorVerificationSource(state.shared.pool, min(state.shared.config.MaximumDuration, 5*time.Second))
	if err != nil {
		return nil, err
	}
	trust := actionFactorTrust{issuer: state.config.Issuer, environment: state.config.Environment, audience: state.config.Audience, keys: state.config.VerificationKeys}
	validator, err := newActionFactorValidator(trust, source, state.shared.config.Coordinator.QueryPolicy.Clock, state.shared.config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &EmailChangeFactorSource{trust: trust, source: source, validator: validator, action: string(action), kind: factorProofOTP}, nil
}

// NewOrganizationActionSecurityKeyFactorSource is
// NewOrganizationActionFactorSource for a security-key-enrolled owner: the
// one-use proof comes from a security-key step-up whose OrganizationActions
// include action, is bound to one organization, and is read, fenced and
// consumed in the security-key proof storage. Only the action command on
// that exact organization record may consume it. It accepts no TOTP or OTP
// proof, and their sources accept none of its proofs. Construction is
// IO-free; install SecurityKeyStepUpMigrationSource before use.
func NewOrganizationActionSecurityKeyFactorSource(stepup *SecurityKeyActiveStepUpService, action auth.Purpose) (*EmailChangeFactorSource, error) {
	if !organizationStepUpAction(action) || stepup == nil || stepup.state == nil {
		return nil, invalidAuthority()
	}
	state := stepup.state
	if !slices.Contains(state.config.OrganizationActions, action) || len(state.config.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	source, err := NewFactorVerificationSource(state.pool, min(state.config.MaximumDuration, 5*time.Second))
	if err != nil {
		return nil, err
	}
	source.kind = factorProofSecurityKey
	trust := actionFactorTrust{issuer: state.config.Issuer, environment: state.config.Environment, audience: state.config.Audience, keys: state.config.VerificationKeys}
	validator, err := newActionFactorValidator(trust, source, state.config.Coordinator.QueryPolicy.Clock, state.config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &EmailChangeFactorSource{trust: trust, source: source, validator: validator, action: string(action), kind: factorProofSecurityKey}, nil
}

// otpOrganizationStepUpAction is an organization owner action an OTP step-up
// may prove: archive, restore, delete or owner transfer.
func otpOrganizationStepUpAction(p auth.Purpose) bool {
	return organizationStepUpAction(p)
}

func newActionFactorValidator(trust actionFactorTrust, source *FactorVerificationSource, now clock.Clock, maximum time.Duration) (*auth.AuthorityAuthenticator, error) {
	keys := make([]auth.AuthorityKey, 0, len(trust.keys))
	for id, key := range trust.keys {
		keys = append(keys, auth.AuthorityKey{ID: id, PublicKey: key})
	}
	validator, err := auth.NewAuthorityAuthenticator(auth.AuthorityConfig{
		Issuer: trust.issuer, Environment: trust.environment, Audience: trust.audience,
		Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: keys, EvidenceKeys: keys,
		Source: factorReauthenticationOnlySource{source}, Clock: now,
		ReadTimeout: min(maximum, 5*time.Second), ClockUncertainty: time.Millisecond, MaximumDelegationDepth: 1,
	})
	if err != nil {
		return nil, invalidAuthority()
	}
	return validator, nil
}

func newActionFactorSource(stepup *TOTPActiveStepUpService, action string) (*EmailChangeFactorSource, error) {
	if stepup == nil || stepup.state == nil {
		return nil, invalidAuthority()
	}
	state := stepup.state()
	if state == nil || !state.permitsPurpose(auth.Purpose(action)) || state.shared == nil || len(state.config.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	source, err := NewFactorVerificationSource(state.shared.pool, min(state.shared.config.MaximumDuration, 5*time.Second))
	if err != nil {
		return nil, err
	}
	trust := actionFactorTrust{issuer: state.config.Issuer, environment: state.config.Environment, audience: state.config.Audience, keys: state.config.VerificationKeys}
	validator, err := newActionFactorValidator(trust, source, state.shared.config.Coordinator.QueryPolicy.Clock, state.shared.config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	return &EmailChangeFactorSource{trust: trust, source: source, validator: validator, action: action, kind: factorProofTOTP}, nil
}

// Prepare authenticates a committed original TOTP proof for the exact email
// action/session/audience and bounded MaximumAge. It neither consumes nor
// infers current factor or session authority. Original must be the separately
// authenticated session frozen by the consumer. Its own factor provenance is
// retained even when the fresh step-up used a different enrolled factor. IO
// observes the issuer's bounded read budget and earlier cancellation. Invalid
// or unavailable evidence denies.
func (s *EmailChangeFactorSource) Prepare(ctx context.Context, proof auth.ReauthenticationProof, use auth.ReauthenticationUse, original session.Session) (EmailChangeFactorAdmission, error) {
	if ctx == nil || s == nil || s.trust.keys == nil || s.source == nil || s.validator == nil {
		return EmailChangeFactorAdmission{}, invalidAuthority()
	}
	if string(use.ProofUse.Purpose) != s.action || use.Action != string(use.ProofUse.Purpose) || use.ProofUse.Audience != s.trust.audience || use.MaximumAge <= 0 || use.MaximumAge > s.maximumAge() || proof.Proof.Method != s.proofMethod() || proof.Proof.Assurance != auth.AssuranceMultiFactor {
		return EmailChangeFactorAdmission{}, identity.ForbiddenError{}
	}
	sessionFactor, err := emailChangeSessionFactor(original, use, s.action != emailChangeAction)
	if err != nil {
		return EmailChangeFactorAdmission{}, err
	}
	ctx, stop := context.WithTimeout(ctx, s.source.maximumDuration)
	defer stop()
	if err := s.validator.ValidateReauthenticationProof(ctx, proof, use); err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return EmailChangeFactorAdmission{}, cause
		}
		return EmailChangeFactorAdmission{}, identity.ForbiddenError{}
	}
	r, err := s.source.readRecord(ctx, proof.Proof.ID)
	if err != nil {
		return EmailChangeFactorAdmission{}, err
	}
	if r.Original.Proof != proof || r.Original.Issuer != s.trust.issuer || r.Original.Environment != s.trust.environment {
		return EmailChangeFactorAdmission{}, identity.ForbiddenError{}
	}
	state := emailChangeFactorCustody{action: s.action, record: r, use: use, sessionFactor: sessionFactor, kind: s.kind}
	return EmailChangeFactorAdmission{custody: func() emailChangeFactorCustody { return state }}, nil
}

// Restore authenticates the same original proof and exact digest retained by
// the email owner's encrypted committed request. Historical lookup never
// renews expiry or waives current-authority/consumption checks. The caller must
// obtain id/digest/use and original session from authenticated origin custody,
// never request fields. The original session's factor is retained separately
// from the action proof's factor; neither is replaced by current metadata.
func (s *EmailChangeFactorSource) Restore(ctx context.Context, id auth.ProofID, digest [32]byte, use auth.ReauthenticationUse, original session.Session) (EmailChangeFactorAdmission, error) {
	if ctx == nil || s == nil || s.source == nil || s.trust.keys == nil {
		return EmailChangeFactorAdmission{}, invalidAuthority()
	}
	sessionFactor, err := emailChangeSessionFactor(original, use, s.action != emailChangeAction)
	if err != nil {
		return EmailChangeFactorAdmission{}, err
	}
	r, err := s.source.readRecord(ctx, id)
	if err != nil {
		return EmailChangeFactorAdmission{}, err
	}
	// The email goal's keyed retry/recovery retains original evidence after
	// expiry. Authenticate its existing signed frame, not present-day validity;
	// CheckAuthority independently enforces the original deadline before use.
	frame, err := r.Original.SigningBytes()
	defer clear(frame)
	originalUse := use
	originalUse.ProofUse.Now = r.Original.Proof.Proof.IssuedAt
	key := s.trust.keys[r.Original.KeyID]
	if err != nil || string(use.ProofUse.Purpose) != s.action || use.Action != string(use.ProofUse.Purpose) || use.ProofUse.Audience != s.trust.audience || use.MaximumAge <= 0 || use.MaximumAge > s.maximumAge() || r.Original.Issuer != s.trust.issuer || r.Original.Environment != s.trust.environment || r.Original.Proof.Proof.Method != s.proofMethod() || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, frame, r.Original.Signature) || r.Original.Proof.Validate(originalUse) != nil {
		return EmailChangeFactorAdmission{}, identity.ForbiddenError{}
	}
	state := emailChangeFactorCustody{action: s.action, record: r, use: use, sessionFactor: sessionFactor, kind: s.kind}
	a := EmailChangeFactorAdmission{custody: func() emailChangeFactorCustody { return state }}
	got, err := a.Digest()
	if err != nil || got != digest {
		return EmailChangeFactorAdmission{}, identity.ForbiddenError{}
	}
	return a, nil
}

// Original returns a copy of signed original evidence, not current authority.
func (a EmailChangeFactorAdmission) Original() (auth.SignedReauthenticationRecord, error) {
	if a.custody == nil {
		return auth.SignedReauthenticationRecord{}, invalidAuthority()
	}
	r := a.custody().record.Original
	r.Signature = slices.Clone(r.Signature)
	return r, nil
}

// Digest binds original signed evidence and its immutable factor generation.
// It is provenance metadata, never a substitute for signature validation.
func (a EmailChangeFactorAdmission) Digest() ([32]byte, error) {
	if a.custody == nil {
		return [32]byte{}, invalidAuthority()
	}
	wire, err := a.custody().kind.encode(a.custody().record)
	defer clear(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(wire), nil
}

// AuthorityVersion is the original observed account-wide factor generation.
func (a EmailChangeFactorAdmission) AuthorityVersion() (uint64, error) {
	if a.custody == nil {
		return 0, invalidAuthority()
	}
	return a.custody().record.FactorAuthorityVersion, nil
}

func (a EmailChangeFactorAdmission) scope(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) (emailChangeFactorCustody, identity.CommandBinding, error) {
	if ctx == nil || a.custody == nil || owner == nil {
		return emailChangeFactorCustody{}, identity.CommandBinding{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return emailChangeFactorCustody{}, identity.CommandBinding{}, err
	}
	spec, ok := command.Feature()
	b, f, _, err := w.FeatureScope(owner)
	state := a.custody()
	proof := state.record.Original.Proof
	if err != nil || !ok || spec.Binding != b || spec.Operation != f.Operation {
		return emailChangeFactorCustody{}, identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if state.action != emailChangeAction {
		// An organization owner action: only its exact native operation, for
		// the proof's own acting user. The returned binding names the actor.
		op, organization := organizationActionOperation(state.action)
		if !organization || f.Operation != op || f.Contributor != organizationMembershipDescriptor() || b.ActorKind != authorization.SubjectUser || proof.Proof.Tenant != string(b.TenantID) || proof.Proof.Subject != string(b.ActorID) {
			return emailChangeFactorCustody{}, identity.CommandBinding{}, identity.ForbiddenError{}
		}
		// A security-key proof is bound to one organization: only the
		// action command on that exact record may use it.
		if state.kind == factorProofSecurityKey && b.RecordID != state.record.OrganizationID {
			return emailChangeFactorCustody{}, identity.CommandBinding{}, identity.ForbiddenError{}
		}
		b.UserID = identity.UserID(b.ActorID)
		return state, b, nil
	}
	request := f.Operation == (identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: "identity.email.change-request.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired})
	confirm := f.Operation == (identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-confirm", SchemaID: "identity.email.change-confirm.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired})
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) || !request && !confirm || proof.Proof.Tenant != string(b.TenantID) || proof.Proof.Subject != string(b.UserID) || request && (b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID)) {
		return emailChangeFactorCustody{}, identity.CommandBinding{}, identity.ForbiddenError{}
	}
	return state, b, nil
}

// CheckAuthority locks the original confirmed enrollment and exact factor
// generation, and rechecks original proof validity with authoritative database
// time. Only the registered self-user change-request or change-confirm Work
// can call it. It grants no primary-session, directory or email authority.
func (a EmailChangeFactorAdmission) CheckAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	state, b, err := a.scope(ctx, w, owner, command)
	if err != nil {
		return err
	}
	r := state.record
	// The proof's own factor: the acting subject's confirmed factor of the
	// proof's kind, still at the proof's enrollment and account generation.
	switch state.kind {
	case factorProofTOTP:
		err = requireTOTPSessionFactor(ctx, w, b, b.UserID, r.Original.CredentialID, TOTPSessionFactorState{EnrollmentVersion: r.Original.CredentialVersion, AuthorityVersion: r.FactorAuthorityVersion})
	case factorProofOTP:
		err = requireOTPSessionFactor(ctx, w, b, b.UserID, r.Original.CredentialID, OTPSessionFactorState{EnrollmentVersion: r.Original.CredentialVersion, AuthorityVersion: r.FactorAuthorityVersion})
	case factorProofSecurityKey:
		err = requireSecurityKeySessionFactor(ctx, w, b, b.UserID, r.Original.CredentialID, SecurityKeySessionFactorState{EnrollmentVersion: r.Original.CredentialVersion, AuthorityVersion: r.FactorAuthorityVersion})
	default:
		err = invalidAuthority()
	}
	if err != nil {
		return err
	}
	if state.sessionFactor != (session.MFAAuthentication{}) {
		m, err := state.sessionFactor.Bindings()
		if err != nil {
			return identity.ForbiddenError{}
		}
		if err := requireActionSessionFactor(ctx, w, b, state.action != emailChangeAction, m); err != nil {
			return err
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	use := state.use
	use.ProofUse.Now = now
	if r.Original.Proof.Validate(use) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// Admit additionally locks the unused original proof for request preparation
// or Apply. The coordinator retains its locks until commit/rollback. It never
// consumes during discovery, signature validation or source restoration.
func (a EmailChangeFactorAdmission) Admit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if err := a.CheckAuthority(ctx, w, owner, command); err != nil {
		return err
	}
	state, b, err := a.scope(ctx, w, owner, command)
	if err != nil || b.OperationID != state.action {
		return identity.ForbiddenError{}
	}
	return lockNativeFactorVerificationUse(ctx, w, state.record, b, false, state.kind)
}

// Consume marks the original evidence once, atomically with the email owner's
// pending attachment, link/delivery, audit and lifecycle. Apply-only; propagate
// any error to abort. The final callback must also call CheckConsumed.
func (a EmailChangeFactorAdmission) Consume(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	if err := a.Admit(ctx, w, owner, command); err != nil {
		return err
	}
	state, b, err := a.scope(ctx, w, owner, command)
	if err != nil {
		return err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return invalidAuthority()
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE `+state.kind.table()+` SET used_command_id=$4,used_purpose=$5,used_at=$6 WHERE tenant_id=$1 AND user_id=$2 AND proof_id=$3 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`, string(b.TenantID), string(b.UserID), string(state.record.Original.Proof.Proof.ID), id, b.OperationID, now)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return a.CheckConsumed(ctx, w, owner, command, b.CommandID)
}

// CheckConsumed requires original consumption by the authenticated originating
// change-request command, plus current unchanged factor authority and original
// validity. Confirmation does not reconsume or accept an unused proof. The
// caller obtains origin from authenticated retained email intent, not the wire.
func (a EmailChangeFactorAdmission) CheckConsumed(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, origin identity.CommandID) error {
	if err := a.CheckAuthority(ctx, w, owner, command); err != nil {
		return err
	}
	state, b, err := a.scope(ctx, w, owner, command)
	if err != nil {
		return err
	}
	if _, err := identity.ParseCommandID(string(origin)); err != nil || b.OperationID == state.action && origin != b.CommandID || state.action != emailChangeAction && b.OperationID != state.action {
		return identity.ForbiddenError{}
	}
	b.CommandID, b.OperationID = origin, state.action
	return lockNativeFactorVerificationUse(ctx, w, state.record, b, true, state.kind)
}

// CheckCurrent performs scanner-safe original-consumption/current-factor
// discovery without a lock, debit or mutation. Explicit completion must repeat
// these checks inside Work. IO is bounded by the original source read budget;
// the proof's original validity is checked at the end, never refreshed.
func (s *EmailChangeFactorSource) CheckCurrent(ctx context.Context, a EmailChangeFactorAdmission, origin identity.CommandID) error {
	if ctx == nil || s == nil || s.source == nil || a.custody == nil {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(string(origin)); err != nil {
		return identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, s.source.maximumDuration)
	defer stop()
	state := a.custody()
	r := state.record
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(origin))
	var sourceFactor session.MFAAuthenticationSpec
	if state.sessionFactor != (session.MFAAuthentication{}) {
		var err error
		sourceFactor, err = state.sessionFactor.Bindings()
		if err != nil {
			return identity.ForbiddenError{}
		}
	}
	var valid bool
	var now time.Time
	err := s.source.pool.Raw().QueryRow(ctx, actionFactorCurrentSQL(s.kind, sourceFactor.Method),
		string(r.Original.Proof.Proof.ID), r.Original.Proof.Proof.Tenant, r.Original.Proof.Proof.Subject, r.Original.CredentialID,
		strconv.FormatUint(r.Original.CredentialVersion, 10), strconv.FormatUint(r.FactorAuthorityVersion, 10), id,
		sourceFactor.FactorID, strconv.FormatUint(sourceFactor.EnrollmentVersion, 10), strconv.FormatUint(sourceFactor.FactorAuthorityVersion, 10), state.action).Scan(&now, &valid)
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	use := state.use
	use.ProofUse.Now = now
	if !valid || r.Original.Proof.Validate(use) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// actionFactorCurrentSQL is CheckCurrent's discovery query: the proof's
// factor in its kind's storage, and the session's completing factor in its
// own kind's storage, so a deployment without a kind's tables never names
// them. Email change sessions keep the TOTP factor check.
func actionFactorCurrentSQL(kind factorProofKind, sessionMethod string) string {
	// The proof's own factor, still confirmed at the proof's enrollment
	// version: a TOTP or OTP factor row, or the security key whose confirmed
	// row_version the proof recorded.
	proofs, factor := kind.table(), ""
	switch kind {
	case factorProofTOTP:
		factor = `JOIN identity_mfa.totp_factors f ON f.tenant_id=v.tenant_id AND f.user_id=v.user_id AND f.factor_id=v.factor_id
 AND f.enrollment_version=v.enrollment_version AND f.state=2 AND f.confirmed_at IS NOT NULL AND f.encrypted_secret IS NOT NULL`
	case factorProofOTP:
		factor = `JOIN identity_mfa.otp_factors f ON f.tenant_id=v.tenant_id AND f.user_id=v.user_id AND f.factor_id=v.factor_id
 AND f.enrollment_version=v.enrollment_version AND f.state=2 AND f.confirmed_at IS NOT NULL AND f.identifier_id IS NOT NULL`
	case factorProofSecurityKey:
		factor = `JOIN identity_mfa.security_key_factors f ON f.tenant_id=v.tenant_id AND f.user_id=v.user_id AND f.factor_id=v.factor_id
 AND f.row_version=v.enrollment_version`
	}
	session := `EXISTS(SELECT 1 FROM identity_mfa.totp_factors sf
   WHERE sf.tenant_id=v.tenant_id AND sf.user_id=v.user_id AND sf.factor_id=$8
   AND sf.enrollment_version=$9::numeric AND a.version=$10::numeric
   AND sf.state=2 AND sf.confirmed_at IS NOT NULL AND sf.encrypted_secret IS NOT NULL)`
	switch sessionMethod {
	case "otp":
		session = `EXISTS(SELECT 1 FROM identity_mfa.otp_factors sf
   WHERE sf.tenant_id=v.tenant_id AND sf.user_id=v.user_id AND sf.factor_id=$8
   AND sf.enrollment_version=$9::numeric AND a.version=$10::numeric
   AND sf.state=2 AND sf.confirmed_at IS NOT NULL AND sf.identifier_id IS NOT NULL)`
	case "security-key":
		session = `EXISTS(SELECT 1 FROM identity_mfa.security_key_factors sf
   WHERE sf.tenant_id=v.tenant_id AND sf.user_id=v.user_id AND sf.factor_id=$8
   AND sf.row_version=$9::numeric AND a.version=$10::numeric)`
	}
	return `SELECT clock_timestamp(),EXISTS(
 SELECT 1 FROM ` + proofs + ` v
 JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
 ` + factor + `
 JOIN identity.commands j ON j.tenant_id=v.tenant_id AND j.purpose=v.used_purpose AND j.command_id=v.used_command_id
 JOIN identity.identity_command_id_claims c ON c.tenant_id=j.tenant_id AND c.purpose=j.purpose AND c.command_id=j.command_id
 WHERE v.proof_id=$1 AND v.tenant_id=$2 AND v.user_id=$3 AND v.factor_id=$4
 AND v.enrollment_version=$5::numeric
 AND v.factor_authority_version=$6::numeric AND a.version=v.factor_authority_version AND a.active_factors BETWEEN 1 AND 64
 AND v.used_command_id=$7 AND v.used_purpose=$11 AND j.state='committed' AND NOT c.retired
 AND ($8='' OR ` + session + `))`
}

// RecoverEmailChangeUse reads only durable consumption metadata for the exact
// registered email request. It grants no authority or replacement proof; the
// sole command journal resolves a committed/unknown result independently.
func RecoverEmailChangeUse(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || owner == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) || f.Operation != (identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: "identity.email.change-request.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}) {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND used_command_id=$3 AND used_purpose='identity.email.change-request')`, string(b.TenantID), string(b.UserID), id)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var used bool
	if !rows.Next() || rows.Scan(&used) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if used {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

// Format hides original correlated evidence and borrowed native owners.
func (EmailChangeFactorSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.EmailChangeFactorSource(redacted)"))
}

// MarshalJSON rejects implicit native-owner export.
func (EmailChangeFactorSource) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit native-owner export.
func (EmailChangeFactorSource) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// Format hides original factor evidence.
func (EmailChangeFactorAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.EmailChangeFactorAdmission(redacted)"))
}

// MarshalJSON rejects implicit original-evidence export.
func (EmailChangeFactorAdmission) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit original-evidence export.
func (EmailChangeFactorAdmission) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// ProofMethod is the authentication method of the source's step-up proofs:
// "totp", "otp" or "security-key". Startup selection only; it grants nothing.
func (s *EmailChangeFactorSource) ProofMethod() string {
	return s.proofMethod()
}

// proofMethod is the authentication method of the source's step-up proofs.
func (s *EmailChangeFactorSource) proofMethod() string {
	return s.kind.method()
}

// requireActionSessionFactor fences the original session's completing
// factor. Email change keeps its TOTP fence (a recovery-code session's
// retained factor is its TOTP factor). An organization owner action fences
// the factor kind that completed the session, independently of the proof's
// kind; recovery-code sessions never reach here.
func requireActionSessionFactor(ctx context.Context, w kernel.Work, b identity.CommandBinding, organizationAction bool, m session.MFAAuthenticationSpec) error {
	if !organizationAction {
		return requireTOTPSessionFactor(ctx, w, b, b.UserID, m.FactorID, TOTPSessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	}
	switch m.Method {
	case "totp":
		return requireTOTPSessionFactor(ctx, w, b, b.UserID, m.FactorID, TOTPSessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	case "otp":
		return requireOTPSessionFactor(ctx, w, b, b.UserID, m.FactorID, OTPSessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	case "security-key":
		return requireSecurityKeySessionFactor(ctx, w, b, b.UserID, m.FactorID, SecurityKeySessionFactorState{EnrollmentVersion: m.EnrollmentVersion, AuthorityVersion: m.FactorAuthorityVersion})
	default:
		return identity.ForbiddenError{}
	}
}

// maximumAge bounds a proof's age: five minutes for email change and the
// fifteen-minute MFA freshness window for an organization owner action.
func (s *EmailChangeFactorSource) maximumAge() time.Duration {
	if s.action == emailChangeAction {
		return 5 * time.Minute
	}
	return 15 * time.Minute
}

func organizationMembershipDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
}

// organizationActionOperation is go-organization's native operation for an
// owner action whose fresh proof a TOTP step-up may supply.
func organizationActionOperation(action string) (identity.FeatureOperation, bool) {
	switch action {
	case "identity.organization.archive", "identity.organization.restore":
		return identity.FeatureOperation{Owner: "organization", OperationID: action, SchemaID: "organization-lifecycle", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}, true
	case "identity.organization.delete":
		return identity.FeatureOperation{Owner: "organization", OperationID: action, SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}, true
	case "identity.organization.owner-transfer":
		return identity.FeatureOperation{Owner: "organization", OperationID: action, SchemaID: "organization-membership", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}, true
	default:
		return identity.FeatureOperation{}, false
	}
}

// RecoverOrganizationActionFactorUse reads only durable consumption metadata
// for the exact registered organization owner action. It grants no authority
// or replacement proof; the sole command journal resolves the result.
func RecoverOrganizationActionFactorUse(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || owner == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	b, f, _, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	op, organization := organizationActionOperation(f.Operation.OperationID)
	if !organization || f.Contributor != organizationMembershipDescriptor() || f.Operation != op || b.ActorKind != authorization.SubjectUser || b.ActorID == "" {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	// A TOTP, OTP or security-key step-up may have supplied the proof; the
	// OTP and security-key proof storage exist only where installed.
	query := `SELECT EXISTS(SELECT 1 FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2 AND used_command_id=$3 AND used_purpose=$4)`
	for _, kind := range []factorProofKind{factorProofOTP, factorProofSecurityKey} {
		installed, err := scanRecoveryBool(ctx, w, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, kind.table())
		if err != nil {
			return kernel.RecoveryUnknown, err
		}
		if installed {
			query += `
 OR EXISTS(SELECT 1 FROM ` + kind.table() + ` WHERE tenant_id=$1 AND user_id=$2 AND used_command_id=$3 AND used_purpose=$4)`
		}
	}
	used, err := scanRecoveryBool(ctx, w, query, string(b.TenantID), string(b.ActorID), id, op.OperationID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if used {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

// scanRecoveryBool reads exactly one boolean row in recovery Work.
func scanRecoveryBool(ctx context.Context, w kernel.RecoveryWork, query string, args ...any) (bool, error) {
	rows, err := w.Query(ctx, query, args...)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var value bool
	if !rows.Next() || rows.Scan(&value) != nil || rows.Next() || rows.Err() != nil {
		return false, identity.UnavailableError{}
	}
	return value, nil
}

// Action is the one proof purpose and action this source consumes.
func (s *EmailChangeFactorSource) Action() string {
	if s == nil {
		return ""
	}
	return s.action
}
