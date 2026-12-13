package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func clearOTPReplacementParent(in *factorUpdateInput) {
	if in != nil {
		clear(in.Primary)
		clear(in.Record.Original.Signature)
	}
}

func (in *otpEnrollmentSendInput) pending(version uint64) *totpURIPending {
	p := &totpURIPending{Input: in.Parent, Replacement: in.Replacement, RowVersion: version, Wire: slices.Clone(in.NativeInput)}
	if in.Replacement != nil {
		p.AuthorityVersion = in.Replacement.OTPReplacement.AuthorityVersion
	} else {
		p.AuthorityVersion = in.Parent.OTP.AuthorityVersion + 1
	}
	return p
}

func (p *totpURIPhase) otpReplacementConfiguration() *OTPReplacementContinuationConfig {
	if p.send != nil {
		return p.send.replacement
	}
	if p.otpConfirmation != nil {
		return p.otpConfirmation.sender.replacement
	}
	return nil
}

// Original management custody stays a management record throughout. No enable
// command, password proof or new authentication deadline is synthesized here.
func (p *totpURIPhase) restoreOTPReplacementParent(ctx context.Context, in *factorUpdateInput) error {
	selected := p.otpReplacementConfiguration()
	if selected == nil || in == nil || in.OTPReplacement == nil {
		return identity.ForbiddenError{}
	}
	s := selected.Management.state()
	b, r := in.Binding, p.request
	validation := &factorUpdatePhase{state: s, request: mfa.FactorUpdateRequest{Action: mfa.Replace, Origin: r.Origin, Network: r.Network}}
	if in.Schema != 1 || b.ValidateFor(factorUpdateOperation()) != nil || b.TenantID != r.TenantID || b.UserID != identity.UserID(r.Caller.Request.Subject.ID) || b.ActorID != identity.ActorID(b.UserID) || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.UserID) || b.PolicyID != s.shared.config.PolicyID || b.PolicyVersion != s.shared.config.Coordinator.AdmissionPolicy.PolicyVersion || b.CorrelationID != string(b.CommandID) || in.Before.Version == 0 || in.Before.Version >= math.MaxUint64-1 || in.Before.State != mfa.FactorActive || in.Before.Method != "otp" || !validation.validOTPReplacementInput(in) || in.Replacement.FactorID != string(r.EnrollmentID) || in.Record.FactorAuthorityVersion >= math.MaxUint64-1 || len(in.Primary) == 0 || len(in.Primary) > 32768 {
		return identity.ForbiddenError{}
	}
	if _, err := s.encodeRecord(in.Record); err != nil {
		return err
	}
	if (mfa.ListResult{Factors: []mfa.FactorProjection{in.Before}}).ValidateAt(in.CreatedAt) != nil {
		return invalidAuthority()
	}
	var primary TOTPReplacementPrimary
	var err error
	if p.send != nil {
		primary, err = selected.Primary.RestoreReplacementForOTPSend(ctx, p.sendRequest, r.CommandID, in.Primary, *in.ReplacementUntil)
	} else {
		primary, err = selected.Primary.RestoreReplacementForOTPConfirmation(ctx, p.otpConfirmRequest, in.Primary, *in.ReplacementUntil)
	}
	if err != nil {
		return err
	}
	original, err := primary.Original()
	if err != nil {
		return err
	}
	bound, err := original.Bindings()
	if err != nil || bound.TenantID != b.TenantID || bound.UserID != b.UserID || in.Record.Original.Proof.SessionID != bound.SessionID || in.Record.Original.Proof.SessionVersion != bound.Version || in.Record.Original.Proof.Action != b.OperationID || in.Record.Original.Issuer != s.evidenceProfile().issuer || in.Record.Original.Environment != s.evidenceProfile().environment {
		return identity.ForbiddenError{}
	}
	until, err := primary.OriginalDeadline()
	if err != nil {
		return err
	}
	ceiling := in.Replacement.ExpiresAt
	for _, candidate := range []time.Time{in.Record.Original.Proof.Proof.ExpiresAt, in.Record.Original.Proof.Proof.IssuedAt.Add(s.config.MaximumAge), bound.Authentication.Proof.IssuedAt.Add(s.config.PrimaryMaximumAge)} {
		if candidate.Before(until) {
			until = candidate
		}
		if candidate.Before(ceiling) {
			ceiling = candidate
		}
	}
	if !until.Equal(in.Until) || !ceiling.Equal(*in.ReplacementUntil) || !in.CreatedAt.Before(in.Until) {
		return identity.ForbiddenError{}
	}
	p.primary = primary
	return nil
}

func (p *totpURIPhase) loadOTPReplacementSendParent(ctx context.Context, k kernel.RequestKeyPreparationBinding) (otpEnrollmentSendInput, bool, error) {
	bad := func(err error) (otpEnrollmentSendInput, bool, error) { return otpEnrollmentSendInput{}, true, err }
	s, r := p.state.enrollment, p.sendRequest
	var parent, fingerprint, ciphertext []byte
	var keyVersion int64
	var version string
	var at time.Time
	err := s.pool.Raw().QueryRow(ctx, `SELECT f.created_command_id,f.row_version::text,k.fingerprint,k.fingerprint_key_version,
CASE WHEN octet_length(k.request_preparation_ciphertext)<=$5 THEN k.request_preparation_ciphertext ELSE ''::bytea END,clock_timestamp()
FROM identity_mfa.otp_factors f JOIN identity.commands c ON c.tenant_id=f.tenant_id AND c.command_id=f.created_command_id AND c.purpose=f.created_purpose AND c.state='committed'
JOIN identity.request_key_mappings k ON k.tenant_id=c.tenant_id AND k.command_id=c.command_id AND k.namespace=$4 AND k.actor_kind='user' AND k.actor_id=f.user_id AND k.method='POST' AND k.route_id=c.purpose
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND f.state=1 AND f.created_purpose='identity.mfa.factor-update'`, string(r.TenantID), string(r.Caller.Request.Subject.ID), string(r.FactorID), s.config.RequestKeys.Namespace, maximumEnrollmentCustody).Scan(&parent, &version, &fingerprint, &keyVersion, &ciphertext, &at)
	defer clear(ciphertext)
	if errors.Is(err, pgx.ErrNoRows) {
		return otpEnrollmentSendInput{}, false, nil
	}
	if err != nil {
		return bad(enrollmentReadError(ctx))
	}
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil || v == 0 || v >= math.MaxUint64-1 || strconv.FormatUint(v, 10) != version || len(fingerprint) != 32 || keyVersion < 1 || keyVersion > math.MaxUint32 || len(ciphertext) == 0 {
		return bad(invalidEnrollment())
	}
	id, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(parent))
	if err != nil {
		return bad(invalidEnrollment())
	}
	op := factorUpdateOperation()
	parentKey := kernel.RequestKeyPreparationBinding{Namespace: s.config.RequestKeys.Namespace, Scope: kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, Admission: kernel.RequestKeyAdmission{CommandID: id, FingerprintKeyVersion: uint32(keyVersion)}, Feature: kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, PolicyVersion: s.config.RequestKeys.Policy.PolicyVersion, IntentDigest: [32]byte(fingerprint)}
	codec := &factorUpdatePhase{state: p.send.replacement.Management.state()}
	aad, err := codec.inputAAD(parentKey)
	if err != nil {
		return bad(err)
	}
	plain, err := (&totpEnrollmentPhase{state: s}).open(ctx, aad, ciphertext)
	if err != nil {
		return bad(err)
	}
	defer clear(plain)
	var original factorUpdateInput
	if decodeEnrollmentJSON(plain, &original) != nil {
		clearOTPReplacementParent(&original)
		return bad(invalidEnrollment())
	}
	retained := false
	defer func() {
		if !retained {
			clear(original.Primary)
			clear(original.Record.Original.Signature)
		}
	}()
	if original.Binding.CommandID != id {
		return bad(identity.ForbiddenError{})
	}
	if err = p.restoreOTPReplacementParent(ctx, &original); err != nil {
		return bad(err)
	}
	m := original.OTPReplacement
	at = at.UTC().Round(0)
	if r.Channel != m.Channel || at.Before(m.CreatedAt) || !at.Before(m.ExpiresAt) {
		return bad(identity.ForbiddenError{})
	}
	credential, err := p.primary.Original()
	if err != nil {
		return bad(err)
	}
	b := original.Binding
	b.CommandID = k.Admission.CommandID
	b.OperationID = otpSendOperation().OperationID
	b.SchemaID = otpSendOperation().SchemaID
	b.CorrelationID = string(b.CommandID)
	b.RecordID = m.FactorID
	var destination string
	err = s.pool.Raw().QueryRow(ctx, `SELECT canonical_value FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND verified AND verification_state=2 AND version=$4::numeric AND verification_version=$5::numeric`, string(b.TenantID), string(b.UserID), string(m.IdentifierID), strconv.FormatUint(m.IdentifierVersion, 10), strconv.FormatUint(m.VerificationVersion, 10)).Scan(&destination)
	if err != nil {
		return bad(enrollmentReadError(ctx))
	}
	repo, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.config.MaximumDuration})
	if err != nil {
		return bad(err)
	}
	recipient, err := repo.ResolveRecipient(ctx, kernel.RecipientQuery{TenantID: b.TenantID, UserID: b.UserID, Kind: identity.IdentifierEmail, CanonicalValue: destination, Eligibility: kernel.RecipientVerified})
	if err != nil {
		return bad(err)
	}
	if recipient.Suppressed || recipient.Identifier.ID != m.IdentifierID || recipient.Identifier.Version != m.IdentifierVersion || recipient.Verification.Version != m.VerificationVersion {
		return bad(identity.ForbiddenError{})
	}
	native, err := p.send.issuance.PrepareEnrollmentSend(ctx, s.pool, b, credential, recipient, at, m.ExpiresAt)
	if err != nil {
		return bad(err)
	}
	retained = true
	return otpEnrollmentSendInput{Schema: 2, Binding: b, Replacement: &original, RowVersion: v, IssuedAt: at, Origin: r.Origin, Network: r.Network, NativeInput: native}, true, nil
}

func (p *totpURIPhase) validOTPReplacementSendInput(in *otpEnrollmentSendInput, k kernel.RequestKeyPreparationBinding) bool {
	b := in.Binding
	s := p.state.enrollment
	if in.Schema != 2 || in.Replacement == nil || in.Replacement.Replacement == nil || in.Replacement.OTPReplacement == nil || in.Parent.Schema != 0 {
		return false
	}
	if in.Root == nil || in.Root.Binding != b || in.Root.Operation != otpSendOperation() || b.ValidateFor(otpSendOperation()) != nil || b.CommandID != k.Admission.CommandID {
		return false
	}
	if b.TenantID != p.request.TenantID || b.UserID != identity.UserID(p.request.Caller.Request.Subject.ID) || b.ActorID != identity.ActorID(b.UserID) || b.ActorKind != authorization.SubjectUser || b.RecordID != string(p.request.EnrollmentID) {
		return false
	}
	if b.PolicyID != s.config.PolicyID || b.PolicyVersion != s.config.Coordinator.AdmissionPolicy.PolicyVersion || b.CorrelationID != string(b.CommandID) || in.Replacement.Binding.CommandID == b.CommandID {
		return false
	}
	if in.RowVersion == 0 || in.RowVersion >= math.MaxUint64-1 || len(in.NativeInput) == 0 || len(in.NativeInput) > 32768 || in.Origin != p.request.Origin || in.Network != p.request.Network {
		return false
	}
	return in.IssuedAt.Location() == time.UTC && in.IssuedAt.Nanosecond()%1000 == 0 && !in.IssuedAt.Before(in.Replacement.CreatedAt) && in.IssuedAt.Before(in.Replacement.Replacement.ExpiresAt)
}

func (p *totpURIPhase) restoreOTPReplacementSendInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, in otpEnrollmentSendInput) error {
	r := p.sendRequest
	p.request = mfa.TotpUriRequest{TenantID: r.TenantID, CommandID: k.Admission.CommandID, EnrollmentID: mfa.EnrollmentID(r.FactorID), Session: r.Enrollment.Session, CSRFToken: r.Enrollment.CSRFToken, Caller: r.Caller, Origin: r.Origin, Network: r.Network}
	retained := false
	defer func() {
		if !retained {
			clear(in.Replacement.Primary)
			clear(in.Replacement.Record.Original.Signature)
			clear(in.NativeInput)
		}
	}()
	if !p.validOTPReplacementSendInput(&in, k) {
		return invalidEnrollment()
	}
	if err := p.restoreOTPReplacementParent(ctx, in.Replacement); err != nil {
		return err
	}
	if in.Replacement.OTPReplacement.Channel != r.Channel {
		return identity.ForbiddenError{}
	}
	p.pending = in.pending(in.RowVersion)
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(in.Binding.CommandID))
	if err != nil {
		return invalidEnrollment()
	}
	var committed bool
	if err := p.state.enrollment.pool.Raw().QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3
AND state='committed' AND terminal_class='committed')`, string(in.Binding.TenantID), otpSendOperation().OperationID, command).Scan(&committed); err != nil {
		return enrollmentReadError(ctx)
	}
	// Fresh preparation needs current authority before admission takes locks.
	// A committed candidate is only a hint to reconcile through the coordinator;
	// confirmation may already have revoked its original session.
	if !committed {
		if err := p.refreshPrimary(ctx); err != nil {
			return err
		}
	}
	p.sendInput = &in
	retained = true
	return nil
}

func (p *totpURIPhase) loadOTPReplacementConfirmation(ctx context.Context, k kernel.RequestKeyPreparationBinding, in otpEnrollmentSendInput, generation uint64, wire []byte, state int64, row, before string, activation []byte) error {
	retained := false
	defer func() {
		if !retained {
			clear(in.Replacement.Primary)
			clear(in.Replacement.Record.Original.Signature)
			clear(in.NativeInput)
		}
	}()
	s := p.otpConfirmation
	source := &totpURIPhase{state: s.sender.common, send: s.sender, request: p.request}
	// This predicate authenticates the retained send root, not a current send
	// request. Confirmation has its own action but the original same-session
	// origin/network and management parent remain exact.
	if !source.validOTPReplacementSendInput(&in, k) {
		return invalidEnrollment()
	}
	if err := p.restoreOTPReplacementParent(ctx, in.Replacement); err != nil {
		return err
	}
	expected := in.RowVersion + 1
	if state == 1 && row != strconv.FormatUint(expected, 10) || state == 2 && (row != strconv.FormatUint(expected+1, 10) || before != strconv.FormatUint(expected, 10) || base64.RawURLEncoding.EncodeToString(activation) != string(p.request.CommandID)) {
		return identity.ForbiddenError{}
	}
	root, err := identity.NewFeatureSessionCommand(*in.Root, p.otpConfirmRequest.Enrollment.Session)
	if err != nil {
		return invalidEnrollment()
	}
	source.command = root
	source.pending = in.pending(in.RowVersion)
	aad, err := source.outputAAD(generation)
	if err != nil {
		return err
	}
	plain, err := (&totpEnrollmentPhase{state: s.shared.enrollment}).open(ctx, aad, wire)
	if err != nil {
		return err
	}
	defer clear(plain)
	var output totpURIOutput
	if decodeEnrollmentJSON(plain, &output) != nil || output.Schema != 2 || output.Generation != generation || output.URI != "" || len(output.OTP) == 0 {
		return invalidEnrollment()
	}
	defer clear(output.OTP)
	p.nativeConfirmation, err = s.owner.RestoreEnrollmentConfirmation(ctx, root, in.NativeInput, generation, output.OTP)
	if err != nil || nilEnrollmentPrimary(p.nativeConfirmation) || p.nativeConfirmation.Contributor() != s.owner.ConfirmationContributor() {
		return invalidEnrollment()
	}
	p.pending = in.pending(expected)
	// Pending confirmation needs a live admission observation. Exact recorded
	// activation instead reconciles after its deliberate original revocation.
	if state == 1 {
		if err := p.refreshPrimary(ctx); err != nil {
			return err
		}
	}
	p.sendInput = &in
	retained = true
	return nil
}
