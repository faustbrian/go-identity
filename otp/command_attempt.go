package otp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	auth "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type attemptCommandScope struct {
	binding   identity.CommandBinding
	operation identity.FeatureOperation
	digest    [32]byte
}

// PrepareForCommand creates one immutable code submission bound to the exact
// consuming command ID and complete trusted structural command/operation scope.
// Select operation from composition, never a request. Root validation freezes
// canonical IDs, explicit user/anonymous namespace, actor, schema and policy.
// Tenant and user subject must match the OTP continuation; anonymous commands
// require its empty pre-account subject. Required record target must match the
// continuation's workflow target. No purpose/permission/current authorization
// is inferred from names: the owning adapter must enforce native operation
// semantics and original pre-auth/session provenance against primary state.
// No caller attempt ID/fingerprint is accepted. Changing any command field
// changes the fingerprint. Preserve the same object through retries; recovery
// carries both original command and attempt identities without code custody.
// This is preparation only, not command admission, reservation or execution.
// Legacy Prepare keeps its exact unbound fingerprint profile; durable command
// adapters must require CommandBinding and reject unbound preparations.
// The explicit MFA arm is the sole exception to the empty pre-account subject:
// its real user remains inside purpose-bound OTP scope while the exact consuming
// MFA command retains the original anonymous browser namespace. Ordinary OTP
// signin/check operations cannot select that arm or substitute a live session.
// Managed email verification binds its canonical workflow target to the real
// identifier record, with complete original session custody and a self-user
// actor. Primary-email change separately binds an opaque original-change
// commitment and real record under its exact consuming operation. Its native
// owner must authenticate the original output and reconstruct the full target;
// locating an origin or preparing an attempt is not replacement authority.
// Explicit OTP-first-password custody permits only command-bound consumption by
// the self-user identity/password identity.password.set action for the original
// target/policy. The native Password owner still selects and enforces its actual
// published schema and fresh authorization; this package declares no such schema.
// Public phone signup binds its original Send challenge to a distinct anonymous
// Verify command record. The action name is not that command's record ID.
// Context/entropy/custody semantics are identical to Prepare. Invalid structural
// or mismatched scope returns ErrInvalidAttempt without underlying input/errors.
func (i AttemptIssuer) PrepareForCommand(ctx context.Context, b identity.CommandBinding, operation identity.FeatureOperation, c Continuation, mode AttemptMode, expectedVersion uint64, code auth.OneTimeCode) (AttemptCommand, error) {
	command, e := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: operation})
	if e != nil || c.state == nil {
		return AttemptCommand{}, ErrInvalidAttempt
	}
	frozen, _ := command.Feature()
	b, operation = frozen.Binding, frozen.Operation
	if !validAttemptCommandScope(b, operation, c, mode) {
		return AttemptCommand{}, ErrInvalidAttempt
	}
	s := &attemptCommandScope{binding: b, operation: operation, digest: attemptCommandDigest(b, operation, c)}
	return i.prepareWithCommand(ctx, rand.Reader, c, mode, expectedVersion, code, s)
}

// MFA retains a real subject under the original anonymous browser namespace.
// Only its explicit custody and exact consuming operation admit that combination;
// the ordinary pre-account OTP profile and released fingerprint bytes stay intact.
func validAttemptCommandScope(b identity.CommandBinding, op identity.FeatureOperation, c Continuation, mode AttemptMode) bool {
	if c.state == nil || string(b.TenantID) != c.state.bindings.Scope.TenantID {
		return false
	}
	scope := c.state.bindings.Scope
	phoneSignupOperation := identity.FeatureOperation{
		Owner: "identity/phone", OperationID: "identity.phone.verify",
		SchemaID: "identity.phone.verify.signup.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow,
	}
	if c.state.phoneSignup || op == phoneSignupOperation {
		return c.state.phoneSignup && op == phoneSignupOperation && validPhoneSignupAttempt(b, c, mode)
	}
	if original, binding, bound := c.state.bindings.Authorization.OTPFirstPasswordSession(); bound {
		s, err := original.Bindings()
		return err == nil && mode == AttemptModeConsume && scope.Purpose == PurposeStepUp && scope.Channel == ChannelEmail &&
			op.Owner == "identity/password" && op.OperationID == "identity.password.set" && op.RecordRequirement == identity.FeatureRecordRequired && op.SubjectRequirement == identity.FeatureSubjectUser &&
			b.TenantID == s.TenantID && b.UserID == s.UserID && b.AnonymousFlowID == "" && b.ActorID == binding.ActorID && b.ActorKind == binding.ActorKind &&
			b.RecordID == binding.TargetID && b.PolicyID == binding.PolicyID && b.PolicyVersion == binding.PolicyVersion
	}
	if original, binding, bound := c.state.bindings.Authorization.MFAContinuation(); bound {
		p, err := original.Bindings()
		return err == nil && mode == AttemptModeConsume && scope.Purpose == PurposeMFA &&
			op == (identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-verify",
				SchemaID: "mfa-otp-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
				SubjectRequirement: identity.FeatureSubjectAnonymousFlow}) &&
			b.UserID == "" && b.RecordID == "" && b.AnonymousFlowID == string(p.Binding.ID) &&
			b.CommandID != binding.PrimaryCommandID && b.CommandID != binding.ContinuationID &&
			scope.SubjectID == string(binding.SubjectID) && scope.TargetID == string(binding.ContinuationID)
	}
	if op == (identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.email-verify",
		SchemaID: "identity.otp.email-verify.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}) {
		target, err := ParseEmailVerificationTarget(scope.TargetID)
		if err != nil {
			return false
		}
		selected, _ := target.Bindings()
		record, bound := c.state.bindings.Authorization.AuthenticatedSession()
		original, sessionErr := record.Bindings()
		return bound && sessionErr == nil && mode == AttemptModeConsume &&
			scope.Purpose == PurposeEmailVerification && scope.Channel == ChannelEmail &&
			string(b.UserID) == scope.SubjectID && b.AnonymousFlowID == "" &&
			b.ActorKind == authorization.SubjectUser && string(b.ActorID) == scope.SubjectID &&
			b.RecordID == string(selected.IdentifierID) && original.TenantID == b.TenantID && original.UserID == b.UserID
	}
	if op == (identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.email-change-confirm",
		SchemaID: "identity.otp.email-change-confirm.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}) {
		origin, err := EmailChangeOriginCommand(scope.TargetID)
		_, identifierErr := identity.ParseIdentifierID(b.RecordID)
		record, bound := c.state.bindings.Authorization.AuthenticatedSession()
		original, sessionErr := record.Bindings()
		return err == nil && identifierErr == nil && bound && sessionErr == nil && mode == AttemptModeConsume &&
			scope.Purpose == PurposeEmailChange && scope.Channel == ChannelEmail &&
			string(b.UserID) == scope.SubjectID && b.AnonymousFlowID == "" &&
			b.ActorKind == authorization.SubjectUser && string(b.ActorID) == scope.SubjectID &&
			b.RecordID != scope.TargetID && b.CommandID != origin && string(b.CommandID) != scope.ChallengeID &&
			string(origin) != scope.ChallengeID && original.TenantID == b.TenantID && original.UserID == b.UserID
	}
	if string(b.UserID) != scope.SubjectID || op.RecordRequirement == identity.FeatureRecordRequired && b.RecordID != scope.TargetID {
		return false
	}
	if record, bound := c.state.bindings.Authorization.PreAuthTransaction(); bound && b.AnonymousFlowID != "" {
		original, _ := record.Bindings()
		return b.AnonymousFlowID == string(original.Binding.ID)
	}
	return true
}

func validPhoneSignupAttempt(binding identity.CommandBinding, continuation Continuation, mode AttemptMode) bool {
	if mode != AttemptModeConsume || binding.ActorKind != authorization.SubjectServiceAccount ||
		binding.RecordID != string(binding.CommandID) {
		return false
	}
	scope := continuation.state.bindings.Scope
	challenge, err := identity.ParseCommandID(scope.ChallengeID)
	if err != nil || challenge == binding.CommandID || scope.PolicyVersion != binding.PolicyVersion {
		return false
	}
	original, ok := continuation.state.bindings.Authorization.PreAuthTransaction()
	if !ok {
		return false
	}
	preAuth, err := original.Bindings()
	return err == nil && binding.AnonymousFlowID == string(preAuth.Binding.ID)
}

// CommandBinding returns owned structural command/operation declarations, not
// authentication or transaction authority. Zero and legacy unbound preparations
// return ErrInvalidAttempt. Copies cannot change the frozen submission. Never
// log/serialize this projection; it contains private IDs. Durable adapters must
// match it to their exact native command and registered coordinator operation.
func (a AttemptCommand) CommandBinding() (identity.CommandBinding, identity.FeatureOperation, error) {
	if a.state == nil || a.state.command == nil {
		return identity.CommandBinding{}, identity.FeatureOperation{}, ErrInvalidAttempt
	}
	return a.state.command.binding, a.state.command.operation, nil
}

// This is a bounded structural scope digest inside the keyed OTP fingerprint,
// NOT the authoritative RFC8949 command fingerprint owned by the coordinator.
// All fields have already passed root bounds before allocation. No secret code
// enters SHA-256; opaque code binding remains inside authentication's HMAC.
func attemptCommandDigest(b identity.CommandBinding, d identity.FeatureOperation, c Continuation) [32]byte {
	encoded := []byte("identity-otp-command-scope-v1\x00")
	_, _, firstPassword := c.state.bindings.Authorization.OTPFirstPasswordSession()
	if firstPassword {
		// This new profile binds VersionPolicy without changing the released
		// command fingerprints of ordinary or MFA continuation profiles.
		encoded = []byte("identity-otp-first-password-command-scope-v1\x00")
	}
	for _, value := range []string{string(b.CommandID), string(b.TenantID), string(b.UserID), b.AnonymousFlowID, string(b.ActorID), string(b.ActorKind), b.OperationID, b.PolicyID, b.SchemaID, b.CorrelationID, b.RecordID, d.Owner, d.OperationID, d.SchemaID} {
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(value)))
		encoded = append(encoded, value...)
	}
	encoded = binary.BigEndian.AppendUint64(encoded, b.PolicyVersion)
	encoded = binary.BigEndian.AppendUint32(encoded, b.SchemaVersion)
	encoded = append(encoded, byte(b.LinkMode))
	encoded = binary.BigEndian.AppendUint32(encoded, d.SchemaVersion)
	encoded = append(encoded, byte(d.RecordRequirement), byte(d.SubjectRequirement))
	if firstPassword {
		encoded = append(encoded, byte(d.VersionPolicy))
	}
	defer clear(encoded)
	return sha256.Sum256(encoded)
}
