package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

// A signin against a suppressed send's decoy carries only the decoy's
// original issuance record in its own encrypted custody: there is no
// recipient and no prospective session. Its field and prefix differ from the
// session custody, so no session phase can ever restore it.
const (
	signinDecoyField         = "signin.decoy-custody"
	signinDecoyCustodyPrefix = "identity-otp-signin-decoy-custody-v1\x00"
)

func signinDecoyCommand(spec identity.FeatureCommandSpec) bool {
	for _, field := range spec.Fields {
		if field.Name == signinDecoyField {
			return true
		}
	}
	return false
}

func signinDecoyAAD(spec identity.FeatureCommandSpec, version uint32) (envelope.Context, error) {
	return commandCustodyAAD(spec, version, "identity-otp-signin-decoy-binding-v1\x00", "identity-otp-signin-decoy-v1")
}

// signinDecoy answers a signin against a suppressed send exactly as a wrong
// code against a real one: the same admission, CAPTCHA, counted attempt and
// charged denial through the sole coordinator, with no session issuer. The
// native owner forces the denial for decoy custody whatever the code is.
func (s *SigninService) signinDecoy(ctx context.Context, r otp.SigninRequest, token []byte, flow nativeFlow, source decoySource) (result otp.SigninResult, err error) {
	continuation, err := source.request.continuation.Bindings()
	if err != nil || continuation.Scope.Purpose != otp.PurposeSignin || source.binding.UserID != "" || s.owner.signin == nil {
		return result, identity.ForbiddenError{}
	}
	if err := s.source.requireCurrent(ctx, source.binding, source.request.authority, flow); err != nil {
		return result, err
	}
	b := source.binding
	operation := s.owner.signin.operation(identity.FeatureSubjectAnonymousFlow)
	b.OperationID, b.SchemaID, b.RecordID = operation.OperationID, operation.SchemaID, ""
	b.CommandID, err = identity.NewCommandID()
	if err != nil {
		return result, ErrUnavailable
	}
	b.CorrelationID = string(b.CommandID)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: operation}
	q := checkQuery(b, b.CommandID, string(operation.OperationID), false)
	caller := s.source.planCaller(r.Caller, q)
	caller.PolicyRevision = authorization.Revision(s.policy.PolicyVersion)
	admission, err := s.coordinator.ObserveCommandAdmission(ctx, q, caller)
	if err != nil {
		return result, err
	}
	if !admission.Absent {
		return result, identity.ForbiddenError{}
	}
	var captchaUse risk.CaptchaEvidenceUse
	if s.captcha != nil {
		var admitted risk.AuthenticationAdmission
		captchaUse, admitted, err = s.admitSigninCaptcha(ctx, r, b, flow, token)
		if err != nil {
			return result, err
		}
		s, err = s.withSigninAdmission(admitted, b)
		if err != nil {
			return result, err
		}
	}
	challenge, version, err := s.readDecoyChallenge(ctx, source.request)
	if err != nil {
		return result, err
	}
	issued, _ := challenge.Bindings()
	ds, _ := issued.Continuation.DigestScope()
	scope, err := s.owner.codec.verifier.ScopeDigest(ds, issued.Digest.KeyVersion)
	if err != nil {
		return result, ErrInvalidCommand
	}
	attempt, err := s.attemptIssuer.PrepareForCommand(ctx, b, operation, issued.Continuation, otp.AttemptModeConsume, version, r.Code)
	if err != nil {
		return result, err
	}
	recovery, _ := attempt.Recovery()
	result.Recovery, err = otp.NewSigninRecovery(otp.SigninRecoveryBindings{SendCommandID: r.SendCommandID, Attempt: recovery, ExpectedVersion: version, DigestKeyVersion: issued.Digest.KeyVersion, ScopeDigest: scope.Value})
	if err != nil {
		return otp.SigninResult{}, err
	}
	_, _, cookie, _ := r.Flow.Bindings()
	command, _, err := s.owner.codec.mapSigninDecoyCommand(ctx, attempt, issued.Digest.KeyVersion, spec, cookie, challenge, source.request.authority)
	if err != nil {
		return result, err
	}
	if s.captcha != nil {
		var captchaPlan kernel.CaptchaEvidencePlan
		mapUse := riskpg.MapCaptchaUseOTPSignin
		if s.owner.signin.phone {
			mapUse = riskpg.MapCaptchaUsePhoneOTPSignin
		}
		command, captchaPlan, err = mapUse(captchaUse, command)
		if err != nil {
			return result, err
		}
		s.owner.signin.captchaUse = &captchaPlan
	}
	f, plan, err := s.signinPlan(ctx, command)
	if err != nil {
		return result, err
	}
	receipt, err := s.coordinator.RecordOTPAttemptDenial(ctx, f.Binding, command, plan)
	result.Issuance.CommandID = b.CommandID
	result.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
	if receipt.Validate() != nil || receipt.Binding != f.Binding || receipt.Feature == nil || receipt.Feature.Operation != operation || receipt.Outcome == identity.CommitOutcomeCommitted {
		return result, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	result.Issuance.CommitOutcome = receipt.Outcome
	result.Issuance.RetryAfter = receipt.RetryAfter
	switch {
	case chargedSigninDenial(receipt, err):
		return result, otp.SigninDeniedError{CommandID: b.CommandID}
	case receipt.Outcome == identity.CommitOutcomeNotCommitted:
		return result, identity.NotCommittedError{CommandID: b.CommandID}
	case receipt.Outcome == identity.CommitOutcomeConflict:
		return result, identity.ConflictError{CommandID: b.CommandID}
	case receipt.Outcome == identity.CommitOutcomeInProgress:
		return result, identity.InProgressError{CommandID: b.CommandID, RetryAfter: receipt.RetryAfter}
	default:
		return result, identity.UnknownCommitError{CommandID: b.CommandID}
	}
}

// recoverSigninDecoy replays a decoy signin's stored outcome exactly as
// RecoverSignin replays a wrong code's: the charged denial from the journal,
// with no comparison, charge or session. A decoy has no recipient to
// re-authorize.
func (s *SigninService) recoverSigninDecoy(ctx context.Context, r otp.SigninRecoveryRequest, source decoySource) (otp.SigninResult, error) {
	continuation, err := source.request.continuation.Bindings()
	if err != nil || continuation.Scope.Purpose != otp.PurposeSignin || source.binding.UserID != "" || s.owner.signin == nil {
		return otp.SigninResult{}, identity.ForbiddenError{}
	}
	b, _ := r.Recovery.Bindings()
	fingerprint, _ := base64.RawURLEncoding.Strict().DecodeString(string(b.Attempt.Fingerprint))
	defer clear(fingerprint)
	plan := kernel.OTPAttemptPlan{AttemptID: string(b.Attempt.AttemptID), AttemptFingerprint: [32]byte(fingerprint), FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion, ChallengeID: string(b.SendCommandID), ScopeDigest: b.ScopeDigest, DigestKeyVersion: b.DigestKeyVersion, ExpectedVersion: b.ExpectedVersion, Mode: kernel.OTPConsume}
	q := checkQuery(source.binding, b.Attempt.CommandID, string(s.owner.signin.operation(identity.FeatureSubjectAnonymousFlow).OperationID), false)
	caller := s.source.planCaller(r.Caller, q)
	receipt, err := s.coordinator.RecoverOTPFeatureCommand(ctx, q, plan, caller)
	if receipt.Feature == nil {
		return otp.SigninResult{}, err
	}
	if receipt.Outcome == identity.CommitOutcomeCommitted {
		// A decoy can never commit; a committed history is not its own.
		return otp.SigninResult{}, ErrUnavailable
	}
	if receipt.Outcome == identity.CommitOutcomeNotCommitted && err != nil {
		if denied, e := s.coordinator.RecoverOTPAttemptDenial(ctx, q, plan, caller); chargedSigninDenial(denied, e) {
			err = otp.SigninDeniedError{CommandID: b.Attempt.CommandID}
		}
	}
	return otp.SigninResult{Recovery: r.Recovery, Issuance: session.IssueResult{CommandID: b.Attempt.CommandID, CommitOutcome: receipt.Outcome, Replayed: true, RetryAfter: receipt.RetryAfter}}, err
}

// readDecoyChallenge rebuilds the decoy's original issued snapshot from its
// committed row and the retained request's policy, and reads the row's
// current version for the attempt, as a real signin reads its challenge's.
func (s *SigninService) readDecoyChallenge(ctx context.Context, request sendRequestRecord) (otp.Challenge, uint64, error) {
	continuation, err := request.continuation.Bindings()
	if err != nil {
		return otp.Challenge{}, 0, ErrInvalidCommand
	}
	scope := continuation.Scope
	schema := pgx.Identifier{s.owner.schema}.Sanitize()
	rows, err := s.sender.pool.Raw().Query(ctx, `SELECT e.digest_key_version,e.scope_digest,e.code_digest,e.issued_at,e.expires_at,e.version::text
 FROM `+schema+`.challenges e WHERE e.tenant_id=$1 AND e.challenge_id=$2 AND e.decoy
 AND EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=e.issue_command_id AND j.tenant_id=e.tenant_id
 AND j.purpose=e.issue_command_purpose AND j.state='committed' AND j.terminal_class='committed')`, scope.TenantID, scope.ChallengeID)
	if err != nil {
		return otp.Challenge{}, 0, custodyFailure(ctx)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return otp.Challenge{}, 0, custodyFailure(ctx)
		}
		return otp.Challenge{}, 0, identity.ForbiddenError{}
	}
	var keyVersion int64
	var scopeDigest, digest []byte
	var issuedAt, expiresAt time.Time
	var versionText string
	if rows.Scan(&keyVersion, &scopeDigest, &digest, &issuedAt, &expiresAt, &versionText) != nil || rows.Next() || rows.Err() != nil {
		return otp.Challenge{}, 0, custodyFailure(ctx)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != versionText || keyVersion < 1 || keyVersion > int64(^uint32(0)) || len(digest) != 32 {
		return otp.Challenge{}, 0, ErrUnavailable
	}
	ds, err := request.continuation.DigestScope()
	if err != nil {
		return otp.Challenge{}, 0, ErrInvalidCommand
	}
	want, err := s.owner.codec.verifier.ScopeDigest(ds, uint32(keyVersion))
	if err != nil || subtle.ConstantTimeCompare(scopeDigest, want.Value[:]) != 1 {
		return otp.Challenge{}, 0, ErrUnavailable
	}
	challenge, err := otp.NewChallenge(otp.ChallengeSpec{Continuation: request.continuation, Policy: request.policy, Digest: otp.StoredCodeDigest{KeyVersion: uint32(keyVersion), Value: [32]byte(digest)}, IssuedAt: issuedAt, ExpiresAt: expiresAt, State: otp.ChallengeIssued, Version: 1})
	if err != nil {
		return otp.Challenge{}, 0, ErrUnavailable
	}
	return challenge, version, nil
}

// mapSigninDecoyCommand seals the decoy's original issuance record as the
// counted command's custody. It freezes no recipient and no session; the
// command can only ever be charged as a denial.
func (c *AttemptCodec) mapSigninDecoyCommand(ctx context.Context, attempt otp.AttemptCommand, version uint32, spec identity.FeatureCommandSpec, cookie auth.BearerCredential, original otp.Challenge, authority AttemptAuthority) (identity.Command, kernel.OTPAttemptPlan, error) {
	fail := func(err error) (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	if ctx == nil || c == nil || c.crypto == nil || len(spec.Fields) != 0 || spec.Binding.UserID != "" {
		return fail(ErrInvalidCommand)
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return fail(err)
	}
	ab, err := attempt.Bindings()
	if err != nil || authority.validate(spec.Binding) != nil {
		return fail(ErrInvalidCommand)
	}
	if _, err := c.validateSigninChallenge(spec, ab, version, original); err != nil {
		return fail(ErrInvalidCommand)
	}
	record := encodeIssuanceRecord(original)
	defer clear(record)
	plain := appendAuthorityText([]byte(signinDecoyCustodyPrefix), string(record))
	defer clear(plain)
	if len(plain) > 8192 {
		return fail(ErrInvalidCommand)
	}
	aad, err := signinDecoyAAD(spec, version)
	if err != nil {
		return fail(ErrInvalidCommand)
	}
	sealed, err := c.crypto.Encrypt(bounded, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.current, Context: aad})
	if err != nil {
		return fail(custodyFailure(bounded))
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > 8192 {
		return fail(ErrUnavailable)
	}
	spec.Fields = []identity.FeatureField{{Name: signinDecoyField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}}}
	return c.MapPreAuthWithAuthority(bounded, attempt, version, spec, cookie, authority)
}

// restoreSigninDecoy authenticates decoy custody from the kernel's
// context-free plan validation.
func (c *AttemptCodec) restoreSigninDecoy(command identity.Command, plan kernel.OTPAttemptPlan) error {
	// The decryption is bounded by the codec maximum.
	//glippy:ignore context/no-background -- context-free kernel validation path, bounded by codec maximum
	return c.restoreSigninDecoyContext(context.Background(), command, plan)
}

// restoreSigninDecoyContext authenticates decoy custody: the exact original
// decoy challenge, attempt, code submission and anonymous browser flow. Any
// session field or a second custody refuses it.
func (c *AttemptCodec) restoreSigninDecoyContext(ctx context.Context, command identity.Command, plan kernel.OTPAttemptPlan) error {
	spec, ok := command.Feature()
	if ctx == nil || c == nil || c.crypto == nil || !ok || plan.Mode != kernel.OTPConsume || spec.Binding.UserID != "" || spec.Operation != signinOperationForBinding(spec.Binding, identity.FeatureSubjectAnonymousFlow) {
		return ErrInvalidCommand
	}
	var wire []byte
	for _, field := range spec.Fields {
		switch {
		case field.Name == signinDecoyField:
			if wire != nil || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) == 0 || len(field.Value.Bytes) > 8192 {
				return ErrInvalidCommand
			}
			wire = field.Value.Bytes
		case field.Name == "otp.attempt-custody", field.Name == "otp.digest-key-version", strings.HasPrefix(field.Name, "captcha."):
		default:
			return ErrInvalidCommand
		}
	}
	if wire == nil {
		return ErrInvalidCommand
	}
	retained, err := c.restoreRecordContext(ctx, spec)
	if err != nil {
		return ErrInvalidCommand
	}
	wantPlan, err := c.recordPlan(retained, plan.DigestKeyVersion)
	if err != nil || wantPlan != plan {
		return ErrInvalidCommand
	}
	attempt, err := c.restoreAttemptContext(ctx, command, plan)
	if err != nil {
		return ErrInvalidCommand
	}
	ab, _ := attempt.Bindings()
	aad, err := signinDecoyAAD(spec, plan.DigestKeyVersion)
	if err != nil {
		return ErrInvalidCommand
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return ErrInvalidCommand
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	plain, err := c.crypto.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return ErrInvalidCommand
	}
	defer clear(plain)
	if len(plain) > 8192 || !bytes.HasPrefix(plain, []byte(signinDecoyCustodyPrefix)) {
		return ErrInvalidCommand
	}
	r := recordReader{data: plain[len(signinDecoyCustodyPrefix):], ok: true}
	original, err := decodeIssuanceRecord([]byte(r.text(8192)))
	if err != nil || !r.ok || len(r.data) != 0 {
		return ErrInvalidCommand
	}
	if _, err := c.validateSigninChallenge(spec, ab, plan.DigestKeyVersion, original); err != nil || ctx.Err() != nil {
		return ErrInvalidCommand
	}
	return nil
}
