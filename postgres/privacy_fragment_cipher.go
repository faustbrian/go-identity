package postgres

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const (
	// Work limits each scalar to 1 MiB. The reserved 4096 bytes cover the
	// v2.0.1 binary envelope and local keyring wrapping overhead, including
	// the library's maximum 2048-byte key reference.
	privacyFragmentChunkBytes    = (1 << 20) - 4096
	privacyFragmentEnvelopeBytes = 1 << 20
)

// privacyExportFragmentCipher owns only local encryption custody. The native
// keyring copies wrapping keys, supports retained-key reads and owns no network
// dependency. It confers no snapshot, contributor or export-worker authority.
type privacyExportFragmentCipher struct {
	active string
	crypto *envelope.Service
}

func newPrivacyExportFragmentCipher(active string, keys map[string][]byte) (*privacyExportFragmentCipher, error) {
	if _, exists := keys[active]; !exists {
		return nil, invalidPrivacyFragmentCipher()
	}
	provider, err := keyring.New(keys)
	if err != nil {
		return nil, invalidPrivacyFragmentCipher()
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		return nil, invalidPrivacyFragmentCipher()
	}
	return &privacyExportFragmentCipher{active: active, crypto: crypto}, nil
}

func (c *privacyExportFragmentCipher) seal(ctx context.Context, snapshot [32]byte, owner string, ordinal int32, plain []byte) (out []byte, err error) {
	defer func() {
		if err != nil {
			clear(out)
			out = nil
		}
	}()
	if c == nil || c.crypto == nil || len(plain) == 0 || len(plain) > privacyFragmentChunkBytes {
		return nil, invalidPrivacyFragmentCipher()
	}
	if err := privacyFragmentContextError(ctx); err != nil {
		return nil, err
	}
	aad, err := privacyFragmentAdditionalData(snapshot, owner, ordinal)
	if err != nil {
		return nil, err
	}
	encrypted, err := c.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.active, Context: aad})
	if err != nil {
		return nil, readFailure(ctx, err)
	}
	out, err = encrypted.MarshalBinary()
	if err != nil || len(out) == 0 || len(out) > privacyFragmentEnvelopeBytes {
		return out, invalidPrivacyFragmentCipher()
	}
	if err := privacyFragmentContextError(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func (c *privacyExportFragmentCipher) open(ctx context.Context, snapshot [32]byte, owner string, ordinal int32, wire []byte) (out []byte, err error) {
	defer func() {
		if err != nil {
			clear(out)
			out = nil
		}
	}()
	if c == nil || c.crypto == nil || len(wire) == 0 || len(wire) > privacyFragmentEnvelopeBytes {
		return nil, invalidPrivacyFragmentCipher()
	}
	if err := privacyFragmentContextError(ctx); err != nil {
		return nil, err
	}
	aad, err := privacyFragmentAdditionalData(snapshot, owner, ordinal)
	if err != nil {
		return nil, err
	}
	encrypted, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, invalidPrivacyFragmentCipher()
	}
	out, err = c.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: encrypted, Context: aad})
	if err != nil {
		return out, readFailure(ctx, err)
	}
	if len(out) == 0 || len(out) > privacyFragmentChunkBytes {
		return out, invalidPrivacyFragmentCipher()
	}
	if err := privacyFragmentContextError(ctx); err != nil {
		return out, err
	}
	return out, nil
}

func privacyFragmentAdditionalData(snapshot [32]byte, owner string, ordinal int32) (envelope.Context, error) {
	// The manifest owns the closed contributor vocabulary; the staging schema
	// reserves ordinal zero for metadata and admits at most 2048 data chunks.
	if snapshot == ([32]byte{}) || !slices.Contains(identity.PrivacyExportContributorsV1(), owner) || ordinal < 0 || ordinal > 2048 {
		return envelope.Context{}, invalidPrivacyFragmentCipher()
	}
	aad, err := envelope.NewContext(map[string]string{
		"domain":   "identity-privacy-export-staged-fragment-v1",
		"snapshot": hex.EncodeToString(snapshot[:]),
		"owner":    owner,
		"ordinal":  strconv.FormatInt(int64(ordinal), 10),
	})
	if err != nil {
		return envelope.Context{}, invalidPrivacyFragmentCipher()
	}
	return aad, nil
}

func privacyFragmentContextError(ctx context.Context) error {
	if ctx == nil {
		return invalidPrivacyFragmentCipher()
	}
	if err := ctx.Err(); err != nil {
		return readFailure(ctx, err)
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return invalidPrivacyFragmentCipher()
	}
	if !time.Now().Before(deadline) {
		return identity.DeadlineExceededError{}
	}
	return nil
}

func invalidPrivacyFragmentCipher() error {
	return identity.InvalidInputError{Field: "privacy_export_fragment_cipher"}
}

func (*privacyExportFragmentCipher) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.privacyExportFragmentCipher(redacted)"))
}

func (*privacyExportFragmentCipher) LogValue() slog.Value {
	return slog.StringValue("postgres.privacyExportFragmentCipher(redacted)")
}

func (*privacyExportFragmentCipher) MarshalJSON() ([]byte, error) {
	return nil, invalidPrivacyFragmentCipher()
}

func (*privacyExportFragmentCipher) MarshalText() ([]byte, error) {
	return nil, invalidPrivacyFragmentCipher()
}
