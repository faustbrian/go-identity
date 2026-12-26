package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const signinCustodyPrefix = "identity-otp-signin-custody-v1\x00"
const signinFactorCustodyPrefix = "identity-otp-signin-custody-v2\x00"

func signinOperation(subject identity.FeatureSubjectRequirement) identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.signin", SchemaID: "identity-otp-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: subject}
}

func phoneSigninOperation(subject identity.FeatureSubjectRequirement) identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.signin", SchemaID: "identity.phone.signin.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: subject}
}

func signinOperationForBinding(binding identity.CommandBinding, subject identity.FeatureSubjectRequirement) identity.FeatureOperation {
	if binding.OperationID == "identity.phone.signin" {
		return phoneSigninOperation(subject)
	}
	return signinOperation(subject)
}

// Only the owned public workflow calls this mapping after restoring Send's
// original encrypted custody and resolving current single-factor policy. It
// freezes the selected recipient and complete prospective session before the
// sole coordinator fingerprints the consuming command. This is not a grant.
func (c *AttemptCodec) mapSigninCommand(ctx context.Context, attempt otp.AttemptCommand, version uint32, spec identity.FeatureCommandSpec, cookie auth.BearerCredential, original issuanceCustody, record session.Session, factors ...uint64) (identity.Command, kernel.OTPAttemptPlan, error) {
	fail := func(err error) (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	if ctx == nil || c == nil || c.crypto == nil || len(spec.Fields) != 0 || original.recipient == nil || len(factors) > 1 {
		return fail(ErrInvalidCommand)
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return fail(err)
	}
	ab, err := attempt.Bindings()
	if err != nil || original.authority.validate(spec.Binding) != nil || c.validateSigninSelection(spec, ab, version, original.challenge, *original.recipient, original.authority, record) != nil {
		return fail(ErrInvalidCommand)
	}
	fields, err := sessionpg.OTPSigninSessionFields(record)
	if err != nil {
		return fail(ErrInvalidCommand)
	}
	digest, err := signinSessionDigest(record)
	if err != nil {
		return fail(ErrInvalidCommand)
	}
	challenge := encodeIssuanceRecord(original.challenge)
	defer clear(challenge)
	var factorVersion uint64
	prefix := signinCustodyPrefix
	if len(factors) == 1 && factors[0] != 0 {
		factorVersion, prefix = factors[0], signinFactorCustodyPrefix
	}
	plain := appendAuthorityText([]byte(prefix), string(challenge))
	plain = appendSendRecipient(plain, *original.recipient)
	plain = append(plain, digest[:]...)
	if factorVersion != 0 {
		// Freeze the preliminary MFA epoch inside existing encrypted custody.
		// A later empty generation must not replace the one policy observed.
		plain = binary.BigEndian.AppendUint64(plain, factorVersion)
	}
	defer clear(plain)
	if len(plain) > 8192 {
		return fail(ErrInvalidCommand)
	}
	aad, err := signinAAD(spec, version)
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
	spec.Fields = append(fields, identity.FeatureField{Name: "signin.custody", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}})
	command, plan, err := c.MapPreAuthWithAuthority(bounded, attempt, version, spec, cookie, original.authority)
	if err != nil {
		return fail(err)
	}
	return command, plan, nil
}

func signinAAD(spec identity.FeatureCommandSpec, version uint32) (envelope.Context, error) {
	return commandCustodyAAD(spec, version, "identity-otp-signin-binding-v1\x00", "identity-otp-signin-v1")
}

// Session fields themselves are not covered by the existing OTP-attempt AAD.
// Commit their canonical complete projection, including CSRF and all epochs,
// inside separately authenticated private custody; never hash a raw bearer.
func signinSessionDigest(record session.Session) ([32]byte, error) {
	fields, err := sessionpg.OTPSigninSessionFields(record)
	if err != nil {
		return [32]byte{}, ErrInvalidCommand
	}
	slices.SortFunc(fields, func(a, b identity.FeatureField) int { return strings.Compare(a.Name, b.Name) })
	wire, err := json.Marshal(fields)
	if err != nil {
		return [32]byte{}, ErrInvalidCommand
	}
	defer clear(wire)
	return sha256.Sum256(append([]byte("identity-otp-signin-session-v1\x00"), wire...)), nil
}

// Restore authenticates only immutable original intent. Live primary policy,
// code comparison and consumption remain the existing native phase owners.
func (c *AttemptCodec) restoreSignin(command identity.Command, plan kernel.OTPAttemptPlan) (session.Session, kernel.RecipientRecord, error) {
	record, recipient, _, err := c.restoreSigninWithFactors(command, plan)
	return record, recipient, err
}

func (c *AttemptCodec) restoreSigninWithFactors(command identity.Command, plan kernel.OTPAttemptPlan) (session.Session, kernel.RecipientRecord, uint64, error) {
	return c.restoreSigninCustody(command, plan, true)
}

// restoreSigninWithFactorsContext is restoreSigninWithFactors under the
// caller's context, for callers that have one.
func (c *AttemptCodec) restoreSigninWithFactorsContext(ctx context.Context, command identity.Command, plan kernel.OTPAttemptPlan) (session.Session, kernel.RecipientRecord, uint64, error) {
	return c.restoreSigninCustodyContext(ctx, command, plan, true)
}

// Protected apply/finalize phases intentionally have no submitted-code access.
// They authenticate retained records, while counted/reservation phases must
// additionally authenticate the separately borrowed exact submission.
func (c *AttemptCodec) restoreSigninCustody(command identity.Command, plan kernel.OTPAttemptPlan, withCode bool) (session.Session, kernel.RecipientRecord, uint64, error) {
	// Reached from the kernel's context-free validation callbacks; the
	// decryption is bounded by the codec maximum.
	//glippy:ignore context/no-background -- context-free kernel validation path, bounded by codec maximum
	return c.restoreSigninCustodyContext(context.Background(), command, plan, withCode)
}

func (c *AttemptCodec) restoreSigninCustodyContext(ctx context.Context, command identity.Command, plan kernel.OTPAttemptPlan, withCode bool) (session.Session, kernel.RecipientRecord, uint64, error) {
	fail := func() (session.Session, kernel.RecipientRecord, uint64, error) {
		return session.Session{}, kernel.RecipientRecord{}, 0, ErrInvalidCommand
	}
	spec, ok := command.Feature()
	if c == nil || c.crypto == nil || !ok || plan.Mode != kernel.OTPConsume || spec.Operation != signinOperationForBinding(spec.Binding, spec.Operation.SubjectRequirement) {
		return fail()
	}
	var wire []byte
	for _, field := range spec.Fields {
		switch {
		case field.Name == "signin.custody":
			if wire != nil || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) == 0 || len(field.Value.Bytes) > 8192 {
				return fail()
			}
			wire = field.Value.Bytes
		case field.Name == "otp.attempt-custody", field.Name == "otp.digest-key-version", strings.HasPrefix(field.Name, "session.result."), strings.HasPrefix(field.Name, "captcha."):
		default:
			return fail()
		}
	}
	if wire == nil {
		return fail()
	}
	// Matching the whole plan also authenticates the attempt's original code
	// commitment; neither a caller's version nor an independently decoded ID wins.
	retained, err := c.restoreRecordContext(ctx, spec)
	if err != nil {
		return fail()
	}
	wantPlan, err := c.recordPlan(retained, plan.DigestKeyVersion)
	if err != nil || wantPlan != plan {
		return fail()
	}
	ab := retained.Attempt
	if withCode {
		attempt, err := c.restoreAttemptContext(ctx, command, plan)
		if err != nil {
			return fail()
		}
		ab, _ = attempt.Bindings()
	}
	authority, err := c.restoreAuthorityContext(ctx, spec)
	if err != nil {
		return fail()
	}
	record, err := sessionpg.OTPSigninSession(command)
	if err != nil {
		return fail()
	}
	aad, err := signinAAD(spec, plan.DigestKeyVersion)
	if err != nil {
		return fail()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return fail()
	}
	if ctx == nil {
		return fail()
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	plain, err := c.crypto.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return fail()
	}
	defer clear(plain)
	prefix := signinCustodyPrefix
	withFactors := bytes.HasPrefix(plain, []byte(signinFactorCustodyPrefix))
	if withFactors {
		prefix = signinFactorCustodyPrefix
	}
	if len(plain) > 8192 || !bytes.HasPrefix(plain, []byte(prefix)) {
		return fail()
	}
	r := recordReader{data: plain[len(prefix):], ok: true}
	challenge, err := decodeIssuanceRecord([]byte(r.text(8192)))
	if err != nil {
		return fail()
	}
	recipient, err := readSendRecipient(&r)
	if err != nil {
		return fail()
	}
	digest := r.take(sha256.Size)
	var factorVersion uint64
	if withFactors {
		wire := r.take(8)
		if !r.ok {
			return fail()
		}
		factorVersion = binary.BigEndian.Uint64(wire)
		if factorVersion == 0 {
			return fail()
		}
	}
	if !r.ok || len(r.data) != 0 {
		return fail()
	}
	want, err := signinSessionDigest(record)
	if err != nil || subtle.ConstantTimeCompare(digest, want[:]) != 1 || c.validateSigninSelection(spec, ab, plan.DigestKeyVersion, challenge, recipient, authority, record) != nil || ctx.Err() != nil {
		return fail()
	}
	return record, recipient, factorVersion, nil
}

// validateSigninOriginal authenticates the original SMS/OTP challenge, attempt,
// recipient and browser shared by the session and phone-MFA profiles.
func (c *AttemptCodec) validateSigninOriginal(spec identity.FeatureCommandSpec, attempt otp.AttemptBindings, version uint32, original otp.Challenge, recipient kernel.RecipientRecord) error {
	fail := func() error { return ErrInvalidCommand }
	b, err := c.validateSigninChallenge(spec, attempt, version, original)
	if err != nil || validateSendRecipient(recipient, b.Scope, spec.Binding) != nil {
		return fail()
	}
	if spec.Binding.OperationID == "identity.phone.signin" && (recipient.Identifier.Kind != identity.IdentifierPhone || recipient.Query.NormalizationProfile == "") {
		return fail()
	}
	return nil
}

// validateSigninChallenge authenticates the original challenge, attempt and
// browser without a recipient: a decoy signin has none to compare.
func (c *AttemptCodec) validateSigninChallenge(spec identity.FeatureCommandSpec, attempt otp.AttemptBindings, version uint32, original otp.Challenge) (otp.ContinuationBindings, error) {
	fail := func() (otp.ContinuationBindings, error) { return otp.ContinuationBindings{}, ErrInvalidCommand }
	issued, err := original.Bindings()
	if err != nil || version != issued.Digest.KeyVersion || issued.State != otp.ChallengeIssued || issued.Version != 1 || issued.UsedAttempts != 0 || issued.FailedAttempts != 0 || issued.Checks != 0 || attempt.CommandID != spec.Binding.CommandID || attempt.Mode != otp.AttemptModeConsume || spec.Operation != signinOperationForBinding(spec.Binding, spec.Operation.SubjectRequirement) || spec.Binding.ValidateFor(spec.Operation) != nil {
		return fail()
	}
	b, err := issued.Continuation.Bindings()
	if err != nil || b.Scope.Purpose != otp.PurposeSignin || !bytes.Equal(appendSendContinuation(nil, issued.Continuation), appendSendContinuation(nil, attempt.Continuation)) {
		return fail()
	}
	if spec.Binding.OperationID == "identity.phone.signin" && b.Scope.Channel != otp.ChannelSMS {
		return fail()
	}
	preauth, ok := b.Authorization.PreAuthTransaction()
	if !ok {
		return fail()
	}
	flow, err := preauth.Bindings()
	if err != nil || spec.Binding.UserID == "" && spec.Binding.AnonymousFlowID != string(flow.Binding.ID) {
		return fail()
	}
	if spec.Binding.OperationID == "identity.phone.signin" && (flow.Binding.Intent.Action != "identity.phone.signin" || flow.Binding.Intent.IdentifierBinding == ([32]byte{})) {
		return fail()
	}
	return b, nil
}

func (c *AttemptCodec) validateSigninSelection(spec identity.FeatureCommandSpec, attempt otp.AttemptBindings, version uint32, original otp.Challenge, recipient kernel.RecipientRecord, authority AttemptAuthority, record session.Session) error {
	fail := func() error { return ErrInvalidCommand }
	if c.validateSigninOriginal(spec, attempt, version, original, recipient) != nil {
		return fail()
	}
	issued, _ := original.Bindings()
	b, _ := issued.Continuation.Bindings()
	preauth, _ := b.Authorization.PreAuthTransaction()
	flow, _ := preauth.Bindings()
	s, err := record.Bindings()
	if err != nil {
		return fail()
	}
	p, err := record.OTPAuthentication().Bindings()
	if err != nil || p.CommandID != spec.Binding.CommandID || string(p.SendCommandID) != b.Scope.ChallengeID || p.ChallengeID != b.Scope.ChallengeID || p.AttemptID != string(attempt.AttemptID) || p.IdentifierID != recipient.Identifier.ID || p.IdentifierKind != recipient.Identifier.Kind || p.IdentifierVersion != recipient.Identifier.Version || p.VerificationVersion != recipient.Verification.Version {
		return fail()
	}
	remember, err := s.Remember.Bindings()
	originalRemember, e := b.RememberPolicy.Bindings()
	if err != nil || e != nil || remember != originalRemember || s.TenantID != spec.Binding.TenantID || s.UserID != recipient.User.ID || s.Version != 1 || s.FamilyVersion != 1 || !s.IssuedAt.Equal(s.LastActivityAt) || !p.AuthenticatedAt.Equal(s.IssuedAt) || s.IssuedAt.Before(issued.IssuedAt) || !stampedWithinFlow(s.IssuedAt, flow.Binding.IssuedAt) {
		return fail()
	}
	until := issued.ExpiresAt
	if flow.Binding.ExpiresAt.Before(until) {
		until = flow.Binding.ExpiresAt
	}
	if !p.ValidUntil.Equal(until) || !s.IssuedAt.Before(until) {
		return fail()
	}
	a, err := s.Authority.Bindings()
	if err != nil || a.Organization.Present || a.Factor.Present || a.Passkey.Present || a.Global.Version != authority.Directory.GlobalVersion || a.Tenant.Version != authority.Directory.TenantVersion || a.User.Version != recipient.UserAuthorityVersion || a.Identifier.Version != recipient.IdentifierAuthorityVersion || a.Credential.Version != recipient.CredentialAuthorityVersion {
		return fail()
	}
	return nil
}
