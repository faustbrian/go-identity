package postgres

import (
	"bytes"
	"encoding/binary"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
)

const firstPasswordAttemptPrefix = "identity-otp-first-password-attempt-v1\x00"

func firstPasswordConfirmationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
}

func firstPasswordAttemptRecord(r otp.CommandAttemptRecord) bool {
	if r.Operation != firstPasswordConfirmationOperation() || r.Binding.ValidateFor(r.Operation) != nil || r.Attempt.Mode != otp.AttemptModeConsume || r.Attempt.CommandID != r.Binding.CommandID {
		return false
	}
	b, err := r.Attempt.Continuation.Bindings()
	_, action, selected := b.Authorization.OTPFirstPasswordSession()
	return err == nil && selected && b.Scope.Purpose == otp.PurposeStepUp && b.Scope.Channel == otp.ChannelEmail &&
		b.Scope.TenantID == string(r.Binding.TenantID) && b.Scope.SubjectID == string(r.Binding.UserID) &&
		b.Scope.TargetID == r.Binding.RecordID && action.TargetID == r.Binding.RecordID &&
		action.ActorID == r.Binding.ActorID && action.ActorKind == r.Binding.ActorKind &&
		action.PolicyID == r.Binding.PolicyID && action.PolicyVersion == r.Binding.PolicyVersion && b.Scope.PolicyVersion == r.Binding.PolicyVersion
}

// Only the selected consuming profile can use this frame. It retains the
// original root-owned MAC and continuation; code, verifier and bearer are absent.
func encodeFirstPasswordAttemptRecord(r otp.CommandAttemptRecord) []byte {
	if !firstPasswordAttemptRecord(r) {
		return nil
	}
	continuation, err := encodeFirstPasswordContinuation(r.Attempt.Continuation)
	if err != nil {
		return nil
	}
	defer clear(continuation)
	out := appendAuthorityText([]byte(firstPasswordAttemptPrefix), string(r.Attempt.AttemptID))
	out = appendAuthorityText(out, string(r.Attempt.Fingerprint))
	out = binary.BigEndian.AppendUint32(out, r.Attempt.FingerprintKeyVersion)
	out = binary.BigEndian.AppendUint64(out, r.Attempt.ExpectedVersion)
	out = binary.BigEndian.AppendUint32(out, uint32(len(continuation)))
	out = append(out, continuation...)
	out = append(out, r.Signature[:]...)
	if len(out) > 8192 {
		clear(out)
		return nil
	}
	return out
}

func decodeFirstPasswordAttemptRecord(data []byte, binding identity.CommandBinding, operation identity.FeatureOperation) (otp.CommandAttemptRecord, error) {
	bad := func() (otp.CommandAttemptRecord, error) { return otp.CommandAttemptRecord{}, ErrInvalidCommand }
	if len(data) > 8192 || !bytes.HasPrefix(data, []byte(firstPasswordAttemptPrefix)) || operation != firstPasswordConfirmationOperation() || binding.ValidateFor(operation) != nil {
		return bad()
	}
	r := recordReader{data: data[len(firstPasswordAttemptPrefix):], ok: true}
	a := otp.AttemptBindings{CommandID: binding.CommandID, AttemptID: otp.AttemptID(r.text(22)), Fingerprint: otp.AttemptFingerprint(r.text(43)), FingerprintKeyVersion: r.u32(), Mode: otp.AttemptModeConsume, ExpectedVersion: r.u64()}
	size := r.u32()
	if !r.ok || size == 0 || size > 8192 {
		return bad()
	}
	var err error
	a.Continuation, err = decodeFirstPasswordContinuation(r.take(int(size)), binding.TenantID, binding.UserID)
	if err != nil {
		return bad()
	}
	record := otp.CommandAttemptRecord{Attempt: a, Binding: binding, Operation: operation}
	copy(record.Signature[:], r.take(32))
	if !r.ok || len(r.data) != 0 || !firstPasswordAttemptRecord(record) {
		return bad()
	}
	canonical := encodeFirstPasswordAttemptRecord(record)
	defer clear(canonical)
	if !bytes.Equal(canonical, data) {
		return bad()
	}
	return record, nil
}
