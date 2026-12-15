package postgres

import (
	"bytes"
	"encoding/binary"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const phoneSignupVerifyAttemptPrefix = "identity-otp-phone-signup-attempt-v1\x00"

// The explicit frame restores only the original v11 continuation. Ordinary v2
// records keep their bytes and cannot acquire signup from a matching purpose.
func encodePhoneSignupVerifyAttemptRecord(record otp.CommandAttemptRecord) []byte {
	if record.Operation != kernel.PhoneSignupVerifyRegistration().Operation || record.Binding.ValidateFor(record.Operation) != nil || record.Attempt.Mode != otp.AttemptModeConsume {
		return nil
	}
	if _, selected := phoneSignupContinuation(record.Attempt.Continuation); !selected {
		return nil
	}
	a := record.Attempt
	out := appendAuthorityText([]byte(phoneSignupVerifyAttemptPrefix), string(a.AttemptID))
	out = appendAuthorityText(out, string(a.Fingerprint))
	out = binary.BigEndian.AppendUint32(out, a.FingerprintKeyVersion)
	out = append(out, byte(a.Mode))
	out = binary.BigEndian.AppendUint64(out, a.ExpectedVersion)
	out = appendSendContinuation(out, a.Continuation)
	return append(out, record.Signature[:]...)
}

func decodePhoneSignupVerifyAttemptRecord(data []byte, binding identity.CommandBinding, operation identity.FeatureOperation) (otp.CommandAttemptRecord, error) {
	bad := func() (otp.CommandAttemptRecord, error) { return otp.CommandAttemptRecord{}, ErrInvalidCommand }
	if len(data) > 8192 || !bytes.HasPrefix(data, []byte(phoneSignupVerifyAttemptPrefix)) || operation != kernel.PhoneSignupVerifyRegistration().Operation || binding.ValidateFor(operation) != nil {
		return bad()
	}
	r := recordReader{data: data[len(phoneSignupVerifyAttemptPrefix):], ok: true}
	a := otp.AttemptBindings{CommandID: binding.CommandID, AttemptID: otp.AttemptID(r.text(22)), Fingerprint: otp.AttemptFingerprint(r.text(43)), FingerprintKeyVersion: r.u32(), Mode: otp.AttemptMode(r.u8()), ExpectedVersion: r.u64()}
	var err error
	a.Continuation, err = readPhoneSignupSendContinuation(&r)
	if err != nil || a.Mode != otp.AttemptModeConsume {
		return bad()
	}
	out := otp.CommandAttemptRecord{Attempt: a, Binding: binding, Operation: operation}
	copy(out.Signature[:], r.take(32))
	if !r.ok || len(r.data) != 0 {
		return bad()
	}
	return out, nil
}
