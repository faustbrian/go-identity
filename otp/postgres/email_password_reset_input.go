package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// OriginalBrowser returns original opaque structural browser custody retained
// by CaptureInput or authenticated RestoreInput. It is not cookie possession,
// current state, a lease or permission. No newer primary record is substituted.
func (i EmailPasswordResetSendInput) OriginalBrowser() (session.PreAuthTransaction, error) {
	s := i.state()
	if s.record.validate(s.binding) != nil {
		return session.PreAuthTransaction{}, ErrInvalidCommand
	}
	b, err := s.record.continuation.Bindings()
	if err != nil {
		return session.PreAuthTransaction{}, ErrInvalidCommand
	}
	original, bound := b.Authorization.PreAuthTransaction()
	if !bound {
		return session.PreAuthTransaction{}, ErrInvalidCommand
	}
	return original, nil
}

func (s *EmailPasswordResetIssuer) inputAAD(binding identity.CommandBinding, generation uint64) (envelope.Context, error) {
	p := s.state()
	if p == nil || generation == 0 || binding.ValidateFor(identity.OTPPasswordResetRequestOperation()) != nil {
		return envelope.Context{}, ErrInvalidCommand
	}
	frame, err := json.Marshal(struct {
		Binding       identity.CommandBinding
		Generation    uint64
		Configuration [32]byte
	}{binding, generation, p.configuration})
	defer clear(frame)
	if err != nil {
		return envelope.Context{}, ErrInvalidCommand
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-otp-email-reset-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// CheckpointInput encrypts the code-free original selection inside the native
// source's existing checkpoint. It contains original browser digests and primary
// metadata, never a bearer, password, code or reset proof. Only acknowledged
// original generation may retain it. This creates no journal, challenge, delivery
// or authority and performs no current-state check or private transaction.
func (s *EmailPasswordResetIssuer) CheckpointInput(ctx context.Context, input EmailPasswordResetSendInput, generation uint64) ([]byte, error) {
	i := input.state()
	aad, err := s.inputAAD(i.binding, generation)
	if ctx == nil || err != nil {
		return nil, ErrInvalidCommand
	}
	plain, err := encodeSendRequestRecord(i.record, i.binding)
	defer clear(plain)
	if err != nil {
		return nil, err
	}
	state := s.state()
	if state == nil {
		return nil, ErrInvalidCommand
	}
	p := state.store.codec
	sealed, err := p.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.current, Context: aad})
	if err != nil {
		return nil, custodyFailure(ctx)
	}
	return sealed.MarshalBinary()
}

// RestoreInput authenticates the unchanged original code-free selection, not
// commitment, live browser possession, OTP or reset permission. The native owner
// must first authorize the source query and prove original issuance committed.
// Restore must then authenticate the actual submitted cookie and original code
// output before use. Source scope, configuration and generation cannot change.
func (s *EmailPasswordResetIssuer) RestoreInput(ctx context.Context, binding identity.CommandBinding, generation uint64, wire []byte) (EmailPasswordResetSendInput, error) {
	aad, err := s.inputAAD(binding, generation)
	if ctx == nil || err != nil || len(wire) == 0 || len(wire) > 32768 {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	state := s.state()
	if state == nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	plain, err := state.store.codec.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > 16384 {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	record, err := decodeSendRequestRecord(plain, binding)
	if err != nil {
		return EmailPasswordResetSendInput{}, err
	}
	i := emailPasswordResetSendInput{binding: binding, record: record}
	return EmailPasswordResetSendInput{read: func() emailPasswordResetSendInput { return i }}, nil
}
