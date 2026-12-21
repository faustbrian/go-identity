package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// MapEmailPasswordResetWithAuthority retains one server-issued consuming code
// attempt within the exact original password, hidden capability and browser
// input. It neither verifies the code nor grants reset permission. The native
// owner must authenticate committed original issuance and current primary/MFA
// authority before mapping, then fence and consume every input in the same Work.
// Map once and retain the result for retry; recovery must not remap an attempt.
func (c *AttemptCodec) MapEmailPasswordResetWithAuthority(ctx context.Context, attempt otp.AttemptCommand, digestKeyVersion uint32, input identity.Command, original AttemptAuthority) (identity.Command, kernel.OTPAttemptPlan, error) {
	bad := func(err error) (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	spec, ok := input.OTPPasswordResetInputFeature()
	password, proof, code, cookie, custody := input.OTPPasswordResetInputCustody()
	if ctx == nil || c == nil || c.crypto == nil || !ok || !custody || original.validate(spec.Binding) != nil || original.Credential.Kind != identity.CredentialPassword || original.Credential.Owner != "identity/password" || string(original.Credential.ID) != spec.Binding.RecordID {
		return bad(ErrInvalidCommand)
	}
	b, err := attempt.Bindings()
	if err != nil {
		return bad(ErrInvalidCommand)
	}
	issuer, retained := c.issuers[b.FingerprintKeyVersion]
	if !retained {
		return bad(ErrInvalidCommand)
	}
	record, err := issuer.SealForCommand(attempt)
	if err != nil || record.Binding != spec.Binding || record.Operation != spec.Operation || !emailOTPResetAttemptRecord(record) {
		return bad(ErrInvalidCommand)
	}
	if _, err := issuer.RestoreForCommand(record, code); err != nil {
		return bad(ErrInvalidCommand)
	}
	mapped, plan, err := c.mapAttempt(ctx, attempt, digestKeyVersion, spec, &original)
	if err != nil {
		return bad(err)
	}
	metadata, _ := mapped.Feature()
	joint, err := identity.NewFeatureOTPPasswordResetInputCommand(metadata, password, proof, code, cookie)
	if err != nil {
		return bad(ErrInvalidCommand)
	}
	return joint, plan, nil
}

func emailOTPResetAttemptRecord(record otp.CommandAttemptRecord) bool {
	b, err := record.Attempt.Continuation.Bindings()
	if err != nil || record.Operation != identity.OTPPasswordResetOperation() || record.Attempt.Mode != otp.AttemptModeConsume || record.Binding.UserID == "" || b.Scope.SubjectID != string(record.Binding.UserID) || b.Scope.Purpose != otp.PurposePasswordReset || b.Scope.Channel != otp.ChannelEmail || b.Scope.TargetID != record.Binding.RecordID || b.Scope.PolicyVersion != record.Binding.PolicyVersion || b.RememberPolicy != (session.RememberPolicy{}) {
		return false
	}
	if source, err := identity.ParseCommandID(b.Scope.ChallengeID); err != nil || source == record.Binding.CommandID {
		return false
	}
	original, bound := b.Authorization.PreAuthTransaction()
	flow, err := original.Bindings()
	return bound && err == nil && flow.Binding.Intent.Purpose == session.PreAuthEmailOTPPasswordRecovery && flow.Binding.Intent.Action == session.EmailOTPPasswordRecoveryAction && flow.Binding.Intent.IdentifierBinding != ([32]byte{}) && flow.Binding.Intent.TenantID == record.Binding.TenantID
}

// Borrow only an exact root-owned compound variant; generic accessors remain
// closed so no other workflow can consume a code without its original inputs.
func emailOTPResetAttemptCustody(command identity.Command) (identity.FeatureCommandSpec, auth.OneTimeCode, bearer.BearerCredential, bool) {
	spec, ok := command.OTPPasswordResetInputFeature()
	_, _, code, cookie, custody := command.OTPPasswordResetInputCustody()
	if !ok {
		spec, ok = command.OTPPasswordResetFeature()
		_, _, code, cookie, custody = command.OTPPasswordResetCustody()
	}
	return spec, code, cookie, ok && custody
}

// NewEmailPasswordResetContributor selects existing native OTP phases only for
// this closed code-reset command. It adds no transaction, journal or password
// authority. Ordinary constructors remain unable to execute joint custody.
func (s *EmailPasswordResetIssuer) NewEmailPasswordResetContributor() (*Contributor, error) {
	native := s.state()
	if native == nil || native.store == nil {
		return nil, ErrInvalidCommand
	}
	store := *native.store
	store.send = nil
	store.emailOTPReset = true
	return &store, nil
}

// PrepareConfirmation creates one new consuming attempt from the authenticated
// original code output. Pool supplies only the exact persisted challenge's
// current version and committed original Send. No code is compared, proof
// consumed or password changed here. The native owner must first authenticate
// original hidden capability custody and current recovery eligibility, then
// retain this mapped compound input unchanged through the sole reset Work.
// Original authority epochs must match the encrypted recipient; only the
// separate actual user-policy snapshot is selected by the native owner now.
func (p PreparedEmailPasswordResetSend) PrepareConfirmation(ctx context.Context, pool *database.Pool, input identity.Command, keyVersion uint32, authority AttemptAuthority) (identity.Command, kernel.OTPAttemptPlan, error) {
	bad := func(err error) (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	s := p.state()
	spec, ok := input.OTPPasswordResetInputFeature()
	_, _, code, cookie, custody := input.OTPPasswordResetInputCustody()
	if ctx == nil || pool == nil || pool.Raw() == nil || s == nil || s.phase == nil || s.phase.store == nil || s.custody.recipient == nil || !ok || !custody || authority.validate(spec.Binding) != nil {
		return bad(fmt.Errorf("email reset attempt inputs: %w", ErrInvalidCommand))
	}
	store := s.phase.store
	ctx, stop := context.WithTimeout(ctx, store.codec.maximumDuration)
	defer stop()
	source := s.input.binding
	recipient := s.custody.recipient
	issued, err := s.custody.challenge.Bindings()
	if err != nil {
		return bad(ErrInvalidCommand)
	}
	continuation, err := issued.Continuation.Bindings()
	if err != nil || spec.Binding.CommandID == source.CommandID || spec.Binding.TenantID != source.TenantID || spec.Binding.UserID != recipient.User.ID || spec.Binding.ActorID != source.ActorID || spec.Binding.ActorKind != source.ActorKind || spec.Binding.PolicyID != source.PolicyID || spec.Binding.PolicyVersion != source.PolicyVersion || spec.Binding.RecordID != continuation.Scope.TargetID {
		return bad(fmt.Errorf("email reset original scope: %w", ErrInvalidCommand))
	}
	if authority.Directory != s.input.record.authority.Directory || authority.UserAuthorityVersion != recipient.UserAuthorityVersion || authority.IdentifierAuthorityVersion != recipient.IdentifierAuthorityVersion || authority.CredentialAuthorityVersion != recipient.CredentialAuthorityVersion || string(authority.Credential.ID) != continuation.Scope.TargetID || authority.Credential.Kind != identity.CredentialPassword || authority.Credential.Owner != "identity/password" {
		return bad(fmt.Errorf("email reset original authority: %w", ErrInvalidCommand))
	}
	original, bound := continuation.Authorization.PreAuthTransaction()
	if !bound {
		return bad(ErrInvalidCommand)
	}
	if _, err := authenticateOriginalPreAuth(ctx, store.preauth, original, cookie); err != nil {
		return bad(err)
	}
	issuer, retained := store.codec.issuers[keyVersion]
	if !retained {
		return bad(ErrInvalidCommand)
	}
	scope, err := issued.Continuation.DigestScope()
	if err != nil {
		return bad(ErrInvalidCommand)
	}
	digest, err := store.codec.verifier.ScopeDigest(scope, issued.Digest.KeyVersion)
	if err != nil {
		return bad(ErrInvalidCommand)
	}
	id, canonical := ownershipID(string(source.CommandID))
	if !canonical {
		return bad(ErrInvalidCommand)
	}
	var encoded string
	err = pool.Raw().QueryRow(ctx, emailOTPResetChallengeVersionQuery(store.schema), string(source.TenantID), string(source.CommandID), int64(issued.Digest.KeyVersion), digest.Value[:], id, source.OperationID, issued.IssuedAt, issued.ExpiresAt).Scan(&encoded)
	if errors.Is(err, pgx.ErrNoRows) {
		return bad(identity.ForbiddenError{})
	}
	if err != nil {
		return bad(custodyFailure(ctx))
	}
	version, err := strconv.ParseUint(encoded, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != encoded {
		return bad(ErrUnavailable)
	}
	attempt, err := issuer.PrepareForCommand(ctx, spec.Binding, spec.Operation, issued.Continuation, otp.AttemptModeConsume, version, code)
	if err != nil {
		return bad(fmt.Errorf("email reset attempt preparation: %w", err))
	}
	command, plan, err := store.codec.MapEmailPasswordResetWithAuthority(ctx, attempt, issued.Digest.KeyVersion, input, authority)
	if err != nil {
		return bad(fmt.Errorf("email reset attempt mapping: %w", err))
	}
	return command, plan, nil
}

func emailOTPResetChallengeVersionQuery(schema string) string {
	return `SELECT e.version::text FROM ` + pgx.Identifier{schema}.Sanitize() + `.challenges e
WHERE e.tenant_id=$1 AND e.challenge_id=$2 AND e.digest_key_version=$3 AND e.scope_digest=$4
AND e.issue_command_id=$5 AND e.issue_command_purpose=$6 AND e.state='issued'
AND e.issued_at=$7 AND e.expires_at=$8 AND e.expires_at>clock_timestamp()
AND EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=e.issue_command_id AND j.tenant_id=e.tenant_id
AND j.purpose=e.issue_command_purpose AND j.state='committed' AND j.terminal_class='committed')`
}
