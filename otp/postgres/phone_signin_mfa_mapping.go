package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// The phone-MFA consuming command never carries a prospective session. Its
// private custody instead freezes the original recipient, the selected factor
// generation and the continuation scope digest the coordinator also retains.
const phoneMFASigninCustodyPrefix = "identity-phone-otp-mfa-custody-v1\x00"

type phoneMFASigninCustody struct {
	recipient kernel.RecipientRecord
	scope     [32]byte
	factor    uint64
}

// mapPhoneMFASigninCommand is called only by the selected phone-MFA service
// after original Send custody, current policy and enrolled factor generation
// were observed. It is correlation for the sole coordinator, not a grant.
func (c *AttemptCodec) mapPhoneMFASigninCommand(ctx context.Context, attempt otp.AttemptCommand, version uint32, spec identity.FeatureCommandSpec, cookie auth.BearerCredential, original issuanceCustody, scope [32]byte, factor uint64) (identity.Command, kernel.OTPAttemptPlan, error) {
	fail := func(err error) (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	if ctx == nil || c == nil || c.crypto == nil || len(spec.Fields) != 0 || original.recipient == nil || scope == ([32]byte{}) || factor == 0 || spec.Binding.OperationID != "identity.phone.signin" {
		return fail(ErrInvalidCommand)
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	ab, err := attempt.Bindings()
	if err != nil || original.authority.validate(spec.Binding) != nil || c.validateSigninOriginal(spec, ab, version, original.challenge, *original.recipient) != nil {
		return fail(ErrInvalidCommand)
	}
	challenge := encodeIssuanceRecord(original.challenge)
	defer clear(challenge)
	plain := appendAuthorityText([]byte(phoneMFASigninCustodyPrefix), string(challenge))
	plain = appendSendRecipient(plain, *original.recipient)
	plain = append(plain, scope[:]...)
	plain = binary.BigEndian.AppendUint64(plain, factor)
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
	spec.Fields = []identity.FeatureField{{Name: "signin.custody", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}}}
	return c.MapPreAuthWithAuthority(bounded, attempt, version, spec, cookie, original.authority)
}

// phoneMFASigninCommand reports whether retained signin custody selects the
// phone-MFA continuation profile. Decryption failure is not a selection.
func (c *AttemptCodec) phoneMFASigninCommand(spec identity.FeatureCommandSpec, plan kernel.OTPAttemptPlan) bool {
	// Like restoreSigninCustody, this pure decryption is reached from the
	// kernel's context-free validation callbacks and is bounded by the codec.
	//glippy:ignore context/no-background -- context-free kernel validation path, bounded by codec maximum
	return c.phoneMFASigninCommandContext(context.Background(), spec, plan)
}

// phoneMFASigninCommandContext is phoneMFASigninCommand under the caller's
// context, for callers that have one.
func (c *AttemptCodec) phoneMFASigninCommandContext(ctx context.Context, spec identity.FeatureCommandSpec, plan kernel.OTPAttemptPlan) bool {
	if spec.Binding.OperationID != "identity.phone.signin" {
		return false
	}
	plain, err := c.openSigninCustody(ctx, spec, plan)
	defer clear(plain)
	return err == nil && bytes.HasPrefix(plain, []byte(phoneMFASigninCustodyPrefix))
}

func (c *AttemptCodec) openSigninCustody(ctx context.Context, spec identity.FeatureCommandSpec, plan kernel.OTPAttemptPlan) ([]byte, error) {
	var wire []byte
	for _, field := range spec.Fields {
		if field.Name == "signin.custody" {
			if wire != nil || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) == 0 || len(field.Value.Bytes) > 8192 {
				return nil, ErrInvalidCommand
			}
			wire = field.Value.Bytes
		}
	}
	if c == nil || c.crypto == nil || wire == nil {
		return nil, ErrInvalidCommand
	}
	aad, err := signinAAD(spec, plan.DigestKeyVersion)
	if err != nil {
		return nil, ErrInvalidCommand
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, ErrInvalidCommand
	}
	if ctx == nil {
		return nil, ErrInvalidCommand
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	plain, err := c.crypto.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil || len(plain) > 8192 {
		clear(plain)
		return nil, ErrInvalidCommand
	}
	return plain, nil
}

// restorePhoneMFASignin authenticates immutable original phone-MFA intent.
// Counted/reservation phases additionally authenticate the borrowed code;
// protected phases authenticate retained records only.
func (c *AttemptCodec) restorePhoneMFASignin(command identity.Command, plan kernel.OTPAttemptPlan, withCode bool) (phoneMFASigninCustody, error) {
	// Reached from the kernel's context-free validation callbacks; the
	// decryption is bounded by the codec maximum.
	//glippy:ignore context/no-background -- context-free kernel validation path, bounded by codec maximum
	return c.restorePhoneMFASigninContext(context.Background(), command, plan, withCode)
}

// restorePhoneMFASigninContext is restorePhoneMFASignin under the caller's
// context, for callers that have one.
func (c *AttemptCodec) restorePhoneMFASigninContext(ctx context.Context, command identity.Command, plan kernel.OTPAttemptPlan, withCode bool) (phoneMFASigninCustody, error) {
	fail := func() (phoneMFASigninCustody, error) { return phoneMFASigninCustody{}, ErrInvalidCommand }
	spec, ok := command.Feature()
	if c == nil || c.crypto == nil || !ok || plan.Mode != kernel.OTPConsume || spec.Operation != phoneSigninOperation(identity.FeatureSubjectAnonymousFlow) {
		return fail()
	}
	for _, field := range spec.Fields {
		switch field.Name {
		case "signin.custody", "otp.attempt-custody", "otp.digest-key-version":
		default:
			return fail()
		}
	}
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
	if _, err := c.restoreAuthorityContext(ctx, spec); err != nil {
		return fail()
	}
	plain, err := c.openSigninCustody(ctx, spec, plan)
	defer clear(plain)
	if err != nil || !bytes.HasPrefix(plain, []byte(phoneMFASigninCustodyPrefix)) {
		return fail()
	}
	r := recordReader{data: plain[len(phoneMFASigninCustodyPrefix):], ok: true}
	challenge, err := decodeIssuanceRecord([]byte(r.text(8192)))
	if err != nil {
		return fail()
	}
	recipient, err := readSendRecipient(&r)
	if err != nil {
		return fail()
	}
	var out phoneMFASigninCustody
	copy(out.scope[:], r.take(32))
	factor := r.take(8)
	if !r.ok || len(r.data) != 0 || len(factor) != 8 {
		return fail()
	}
	out.recipient, out.factor = recipient, binary.BigEndian.Uint64(factor)
	if out.factor == 0 || subtle.ConstantTimeCompare(out.scope[:], make([]byte, 32)) == 1 || c.validateSigninOriginal(spec, ab, plan.DigestKeyVersion, challenge, recipient) != nil {
		return fail()
	}
	return out, nil
}
