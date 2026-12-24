package reference

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"

	identity "github.com/faustbrian/go-identity"
)

// Match Audit/PostgreSQL's bounded artifact custody. A full export uses at
// most 128 independently sealed 512 KiB chunks; the manifest's bound includes
// its nonce and authentication tag rather than only its plaintext metadata.
const (
	auditExportManifestSealedLimit = 128 << 10
	auditExportChunkPlaintextLimit = 512 << 10
	auditExportChunkCountLimit     = 128
)

var errInvalidAuditExportSeal = errors.New("identity/reference: invalid export artifact")

// Scope contains immutable identities and keyed digests, never serialized
// query inputs or output content. Possession does not establish read authority.
type auditExportSealScope struct {
	TenantID        identity.TenantID
	ActorID         identity.UserID
	CommandID       identity.CommandID
	InvestigationID identity.InvestigationID
	AuditID         identity.AuditID
	QueryDigest     [32]byte
	RequestDigest   [32]byte
}

// The cipher retains only scoped encryption state. Every operation returns
// caller-owned bytes and neither modifies nor retains its input slices.
type auditExportArtifactCipher struct {
	manifest    cipher.AEAD
	chunk       cipher.AEAD
	manifestAAD []byte
	chunkAAD    []byte
}

func newAuditExportArtifactCipher(key [32]byte, scope auditExportSealScope) (auditExportArtifactCipher, error) {
	if key == ([32]byte{}) || !identity.AuditID(scope.TenantID).Valid() || !identity.AuditID(scope.ActorID).Valid() ||
		!scope.InvestigationID.Valid() || !scope.AuditID.Valid() || scope.AuditID == identity.AuditID(scope.InvestigationID) ||
		scope.QueryDigest == ([32]byte{}) || scope.RequestDigest == ([32]byte{}) {
		return auditExportArtifactCipher{}, errInvalidAuditExportSeal
	}
	if _, err := identity.ParseCommandID(string(scope.CommandID)); err != nil {
		return auditExportArtifactCipher{}, errInvalidAuditExportSeal
	}
	encoded, err := json.Marshal(scope)
	if err != nil {
		return auditExportArtifactCipher{}, errInvalidAuditExportSeal
	}
	manifest, manifestAAD, err := auditExportArtifactAEAD(key, encoded, "manifest")
	if err != nil {
		return auditExportArtifactCipher{}, err
	}
	chunk, chunkAAD, err := auditExportArtifactAEAD(key, encoded, "chunk")
	if err != nil {
		return auditExportArtifactCipher{}, err
	}
	return auditExportArtifactCipher{manifest: manifest, chunk: chunk, manifestAAD: manifestAAD, chunkAAD: chunkAAD}, nil
}

func auditExportArtifactAEAD(key [32]byte, scope []byte, purpose string) (cipher.AEAD, []byte, error) {
	// Independent versioned domains keep this key separate from retained query
	// intents and from the other artifact kind, even under the same supplied key.
	prf := hmac.New(sha256.New, key[:])
	_, _ = prf.Write([]byte("identity.audit.export/key/v1\x00" + purpose + "\x00"))
	_, _ = prf.Write(scope)
	material := prf.Sum(nil)
	defer clear(material)
	block, err := aes.NewCipher(material)
	if err != nil {
		return nil, nil, errInvalidAuditExportSeal
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, errInvalidAuditExportSeal
	}
	aad := append([]byte("identity.audit.export/seal/v1\x00"+purpose+"\x00"), scope...)
	return aead, aad, nil
}

func (c auditExportArtifactCipher) sealManifest(plaintext []byte) ([]byte, error) {
	if c.manifest == nil || len(plaintext) > auditExportManifestSealedLimit-c.manifest.Overhead() {
		return nil, errInvalidAuditExportSeal
	}
	return c.manifest.Seal(nil, nil, plaintext, c.manifestAAD), nil // #nosec G407 -- NewGCMWithRandomNonce draws a fresh nonce on Seal and requires a nil one.
}

func (c auditExportArtifactCipher) openManifest(sealed []byte) ([]byte, error) {
	if c.manifest == nil || len(sealed) < c.manifest.Overhead() || len(sealed) > auditExportManifestSealedLimit {
		return nil, errInvalidAuditExportSeal
	}
	plaintext, err := c.manifest.Open(nil, nil, sealed, c.manifestAAD)
	if err != nil {
		return nil, errInvalidAuditExportSeal
	}
	return plaintext, nil
}

func (c auditExportArtifactCipher) sealChunk(index uint32, plaintext []byte) ([]byte, error) {
	if c.chunk == nil || index >= auditExportChunkCountLimit || len(plaintext) == 0 || len(plaintext) > auditExportChunkPlaintextLimit {
		return nil, errInvalidAuditExportSeal
	}
	return c.chunk.Seal(nil, nil, plaintext, c.chunkIndexAAD(index)), nil // #nosec G407 -- NewGCMWithRandomNonce draws a fresh nonce on Seal and requires a nil one.
}

func (c auditExportArtifactCipher) openChunk(index uint32, sealed []byte) ([]byte, error) {
	if c.chunk == nil || index >= auditExportChunkCountLimit || len(sealed) <= c.chunk.Overhead() ||
		len(sealed) > auditExportChunkPlaintextLimit+c.chunk.Overhead() {
		return nil, errInvalidAuditExportSeal
	}
	plaintext, err := c.chunk.Open(nil, nil, sealed, c.chunkIndexAAD(index))
	if err != nil {
		return nil, errInvalidAuditExportSeal
	}
	return plaintext, nil
}

func (c auditExportArtifactCipher) chunkIndexAAD(index uint32) []byte {
	// A fixed-width big-endian suffix authenticates the exact ordered slot
	// without mutating the shared scope binding when calls overlap.
	aad := make([]byte, len(c.chunkAAD)+4)
	copy(aad, c.chunkAAD)
	binary.BigEndian.PutUint32(aad[len(c.chunkAAD):], index)
	return aad
}
