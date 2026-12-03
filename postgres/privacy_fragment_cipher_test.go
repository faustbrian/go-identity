package postgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func fragmentCipherContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return ctx
}

func fragmentCipherFixture(t *testing.T) *privacyExportFragmentCipher {
	t.Helper()
	cipher, err := newPrivacyExportFragmentCipher("fragment-key-v1", map[string][]byte{"fragment-key-v1": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

func TestPrivacyFragmentCipherRoundTripAndBinding(t *testing.T) {
	ctx, cipher := fragmentCipherContext(t), fragmentCipherFixture(t)
	snapshot, owner, plain := [32]byte{1}, "identity/apikey", []byte("private staged fragment")
	for _, ordinal := range []int32{0, 1, 2048} {
		wire, err := cipher.seal(ctx, snapshot, owner, ordinal, plain)
		if err != nil || len(wire) == 0 || bytes.Contains(wire, plain) {
			t.Fatal("fragment was not encrypted", err)
		}
		if _, err := envelope.ParseEnvelope(wire); err != nil {
			t.Fatal("not a binary secret envelope", err)
		}
		opened, err := cipher.open(ctx, snapshot, owner, ordinal, wire)
		if err != nil || !bytes.Equal(opened, plain) {
			t.Fatal("round trip lost the fragment", err)
		}
		clear(opened)
		second, err := cipher.seal(ctx, snapshot, owner, ordinal, plain)
		if err != nil || bytes.Equal(second, wire) {
			t.Fatal("independent encryptions reused their wire representation", err)
		}
		for name, attempt := range map[string]struct {
			snapshot [32]byte
			owner    string
			ordinal  int32
			wire     []byte
		}{
			"snapshot": {[32]byte{2}, owner, ordinal, wire},
			"owner":    {snapshot, "identity/delivery", ordinal, wire},
			"ordinal":  {snapshot, owner, ordinal ^ 1, wire},
			"tampered": {snapshot, owner, ordinal, bytes.Clone(wire)},
		} {
			t.Run(fmt.Sprintf("%d/%s", ordinal, name), func(t *testing.T) {
				if name == "tampered" {
					attempt.wire[len(attempt.wire)-1] ^= 1
				}
				out, err := cipher.open(ctx, attempt.snapshot, attempt.owner, attempt.ordinal, attempt.wire)
				if err == nil || out != nil {
					t.Fatal("foreign or corrupt fragment released plaintext")
				}
			})
		}
	}
}

func TestPrivacyFragmentCipherCopiesKeysAndRetainsRotationReads(t *testing.T) {
	ctx := fragmentCipherContext(t)
	oldKey, newKey := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	keys := map[string][]byte{"old-key": oldKey}
	old, err := newPrivacyExportFragmentCipher("old-key", keys)
	if err != nil {
		t.Fatal(err)
	}
	clear(oldKey)
	delete(keys, "old-key")
	plain, snapshot := []byte("retained fragment"), [32]byte{3}
	wire, err := old.seal(ctx, snapshot, "identity/delivery", 0, plain)
	if err != nil {
		t.Fatal("caller mutation damaged copied keys", err)
	}
	rotated, err := newPrivacyExportFragmentCipher("new-key", map[string][]byte{"old-key": bytes.Repeat([]byte{1}, 32), "new-key": newKey})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := rotated.open(ctx, snapshot, "identity/delivery", 0, wire)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatal("rotation lost retained reads", err)
	}
	clear(opened)
	newWire, err := rotated.seal(ctx, snapshot, "identity/delivery", 1, plain)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := envelope.ParseEnvelope(newWire)
	if err != nil || parsed.KeyReference() != "new-key" {
		t.Fatal("rotation did not use active key", err)
	}
	retired, err := newPrivacyExportFragmentCipher("new-key", map[string][]byte{"new-key": newKey})
	if err != nil {
		t.Fatal(err)
	}
	for name, reader := range map[string]*privacyExportFragmentCipher{"retired": retired, "old-only": old} {
		t.Run(name, func(t *testing.T) {
			unavailable := wire
			ordinal := int32(0)
			if name == "old-only" {
				unavailable = newWire
				ordinal = 1
			}
			out, err := reader.open(ctx, snapshot, "identity/delivery", ordinal, unavailable)
			if err == nil || out != nil {
				t.Fatal("missing key released plaintext")
			}
		})
	}
}

func TestPrivacyFragmentCipherValidatesConfiguration(t *testing.T) {
	for name, config := range map[string]struct {
		active string
		keys   map[string][]byte
	}{
		"absent":        {"key", nil},
		"active-absent": {"missing", map[string][]byte{"key": make([]byte, 32)}},
		"short-key":     {"key", map[string][]byte{"key": make([]byte, 31)}},
		"empty-active":  {"", map[string][]byte{"key": make([]byte, 32)}},
		"invalid-ref":   {"key\n", map[string][]byte{"key\n": make([]byte, 32)}},
	} {
		t.Run(name, func(t *testing.T) {
			cipher, err := newPrivacyExportFragmentCipher(config.active, config.keys)
			var invalid identity.InvalidInputError
			if cipher != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid key configuration accepted")
			}
		})
	}
}

func TestPrivacyFragmentCipherRejectsInvalidScopeAndBounds(t *testing.T) {
	ctx, cipher := fragmentCipherContext(t), fragmentCipherFixture(t)
	for name, scope := range map[string]struct {
		snapshot [32]byte
		owner    string
		ordinal  int32
	}{
		"zero-snapshot": {[32]byte{}, "identity/apikey", 0},
		"empty-owner":   {[32]byte{1}, "", 0},
		"unknown-owner": {[32]byte{1}, "unknown", 0},
		"negative":      {[32]byte{1}, "identity/apikey", -1},
		"too-many":      {[32]byte{1}, "identity/apikey", 2049},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := cipher.seal(ctx, scope.snapshot, scope.owner, scope.ordinal, []byte("private"))
			if err == nil || out != nil {
				t.Fatal("invalid seal scope accepted")
			}
			out, err = cipher.open(ctx, scope.snapshot, scope.owner, scope.ordinal, []byte("wire"))
			if err == nil || out != nil {
				t.Fatal("invalid open scope accepted")
			}
		})
	}
	for _, plain := range [][]byte{nil, {}, make([]byte, privacyFragmentChunkBytes+1)} {
		if out, err := cipher.seal(ctx, [32]byte{1}, "identity/apikey", 1, plain); err == nil || out != nil {
			t.Fatal("invalid plaintext length accepted")
		}
	}
	for _, wire := range [][]byte{nil, {}, []byte("malformed"), make([]byte, privacyFragmentEnvelopeBytes+1)} {
		if out, err := cipher.open(ctx, [32]byte{1}, "identity/apikey", 1, wire); err == nil || out != nil {
			t.Fatal("invalid envelope accepted")
		}
	}
	plain := bytes.Repeat([]byte{1}, privacyFragmentChunkBytes)
	wire, err := cipher.seal(ctx, [32]byte{1}, "identity/apikey", 1, plain)
	if err != nil || len(wire) > privacyFragmentEnvelopeBytes {
		t.Fatal("maximum fragment cannot fit Work scalar limit", err)
	}
	opened, err := cipher.open(ctx, [32]byte{1}, "identity/apikey", 1, wire)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatal("maximum fragment did not round trip", err)
	}
	clear(opened)
	const fixtureReference = "fragment-key-v1"
	provider, err := keyring.New(map[string][]byte{fixtureReference: bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := [32]byte{1}
	aad, err := envelope.NewContext(map[string]string{"domain": "identity-privacy-export-staged-fragment-v1", "snapshot": hex.EncodeToString(snapshot[:]), "owner": "identity/apikey", "ordinal": "1"})
	if err != nil {
		t.Fatal(err)
	}
	oversized, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: make([]byte, privacyFragmentChunkBytes+1), KeyReference: fixtureReference, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err = oversized.MarshalBinary()
	if err != nil || len(wire) > privacyFragmentEnvelopeBytes {
		t.Fatal("oversized plaintext fixture exceeds wire limit", err)
	}
	if out, err := cipher.open(ctx, snapshot, "identity/apikey", 1, wire); err == nil || out != nil {
		t.Fatal("authenticated oversized plaintext released")
	}
}

func TestPrivacyFragmentCipherRequiresLiveBoundedContext(t *testing.T) {
	cipher, ctx := fragmentCipherFixture(t), fragmentCipherContext(t)
	wire, err := cipher.seal(ctx, [32]byte{1}, "identity/apikey", 1, []byte("private"))
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	for name, bad := range map[string]context.Context{"nil": nil, "unbounded": context.Background(), "cancelled": cancelled, "expired": expired} {
		t.Run(name, func(t *testing.T) {
			for _, open := range []bool{false, true} {
				var out []byte
				var err error
				if open {
					out, err = cipher.open(bad, [32]byte{1}, "identity/apikey", 1, wire)
				} else {
					out, err = cipher.seal(bad, [32]byte{1}, "identity/apikey", 1, []byte("private"))
				}
				if err == nil || out != nil {
					t.Fatal("invalid context released output")
				}
				if name == "cancelled" && !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation classification lost", err)
				}
				if name == "expired" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("deadline classification lost", err)
				}
			}
		})
	}
	var zero *privacyExportFragmentCipher
	if out, err := zero.seal(ctx, [32]byte{1}, "identity/apikey", 1, []byte("private")); err == nil || out != nil {
		t.Fatal("nil cipher accepted seal")
	}
	if out, err := zero.open(ctx, [32]byte{1}, "identity/apikey", 1, wire); err == nil || out != nil {
		t.Fatal("nil cipher accepted open")
	}
}

func TestPrivacyFragmentCipherRedactsFormatting(t *testing.T) {
	cipher := fragmentCipherFixture(t)
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(format, cipher); got != "postgres.privacyExportFragmentCipher(redacted)" {
			t.Fatal("cipher formatting was not redacted")
		}
	}
	if _, err := json.Marshal(cipher); err == nil {
		t.Fatal("cipher allowed implicit serialization")
	}
}

type fragmentCipherLateCancellation struct {
	context.Context
	checks int
}

func (c *fragmentCipherLateCancellation) Err() error {
	c.checks++
	if c.checks >= 3 {
		return context.Canceled
	}
	return nil
}

func TestPrivacyFragmentCipherDiscardsOutputWhenContextExpiresDuringCrypto(t *testing.T) {
	cipher, ctx := fragmentCipherFixture(t), fragmentCipherContext(t)
	wire, err := cipher.seal(ctx, [32]byte{1}, "identity/apikey", 1, []byte("private"))
	if err != nil {
		t.Fatal(err)
	}
	for _, open := range []bool{false, true} {
		late := &fragmentCipherLateCancellation{Context: ctx}
		var out []byte
		var err error
		if open {
			out, err = cipher.open(late, [32]byte{1}, "identity/apikey", 1, wire)
		} else {
			out, err = cipher.seal(late, [32]byte{1}, "identity/apikey", 1, []byte("private"))
		}
		if out != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("late cancellation released output", err)
		}
	}
}
