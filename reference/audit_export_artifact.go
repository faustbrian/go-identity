package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
)

type auditExportManifest struct {
	Version      uint8
	Format       AuditExportFormat
	Records      uint32
	Bytes        uint64
	Digest       [32]byte
	Continuation string
	Anchor       time.Time
	// Per emitted row, marks resource.id values sourced from a user. Such
	// a resource has the additional subject.id grant on both read and replay.
	UserResources []byte
}

func (m auditExportManifest) valid(req AuditExportRequest, chunkCount uint32) bool {
	if m.Version != 1 || m.Format != req.Format || m.Records > req.MaximumRecords || m.Bytes > req.MaximumBytes ||
		m.Records > auditExportMaxRecords || m.Bytes > auditExportMaxBytes || m.Digest == ([32]byte{}) || m.Anchor.IsZero() ||
		!validAuditExportCursorInput(m.Continuation) || m.Records > 0 && m.Bytes == 0 || !validAuditExportResourceBits(m.UserResources, m.Records) {
		return false
	}
	return uint64(chunkCount) == (m.Bytes+auditExportChunkPlaintextLimit-1)/auditExportChunkPlaintextLimit
}

func validAuditExportResourceBits(bits []byte, count uint32) bool {
	if count > auditExportMaxRecords || len(bits) != int((count+7)/8) {
		return false
	}
	return count%8 == 0 || bits[len(bits)-1]>>uint(count%8) == 0
}

func auditExportStorageScope(scope auditExportSealScope) auditpg.AuditExportArtifactScope {
	return auditpg.AuditExportArtifactScope{TenantID: string(scope.TenantID), CommandID: scope.CommandID, ActorID: string(scope.ActorID),
		InvestigationID: string(scope.InvestigationID), QueryDigest: scope.QueryDigest, RequestDigest: scope.RequestDigest, AuditRecordID: string(scope.AuditID)}
}

func sealAuditExportOutput(ctx context.Context, key [32]byte, scope auditExportSealScope, req AuditExportRequest, manifest auditExportManifest, content []byte) (artifact auditpg.AuditExportArtifact, chunks [][]byte, err error) {
	if len(content) > auditExportMaxBytes || uint64(len(content)) != manifest.Bytes || sha256.Sum256(content) != manifest.Digest {
		return artifact, nil, identity.UnavailableError{}
	}
	chunkCount := uint32((len(content) + auditExportChunkPlaintextLimit - 1) / auditExportChunkPlaintextLimit) // #nosec G115 -- content is at most 64 MiB, checked above.
	if !manifest.valid(req, chunkCount) {
		return artifact, nil, identity.UnavailableError{}
	}
	sealer, err := newAuditExportArtifactCipher(key, scope)
	if err != nil {
		return artifact, nil, identity.UnavailableError{}
	}
	plain, err := json.Marshal(manifest)
	if err != nil {
		return artifact, nil, identity.UnavailableError{}
	}
	defer clear(plain)
	sealedManifest, err := sealer.sealManifest(plain)
	if err != nil {
		return artifact, nil, identity.UnavailableError{}
	}
	sealedChunks := make([][]byte, 0, chunkCount)
	defer func() {
		if err != nil {
			clear(sealedManifest)
			for _, chunk := range sealedChunks {
				clear(chunk)
			}
		}
	}()
	for index := range chunkCount {
		if ctx.Err() != nil {
			return artifact, nil, ctx.Err()
		}
		start := int(index) * auditExportChunkPlaintextLimit
		chunk, err := sealer.sealChunk(index, content[start:min(start+auditExportChunkPlaintextLimit, len(content))])
		if err != nil {
			return artifact, nil, identity.UnavailableError{}
		}
		sealedChunks = append(sealedChunks, chunk)
	}
	return auditpg.AuditExportArtifact{Scope: auditExportStorageScope(scope), SealedManifest: sealedManifest, ChunkCount: chunkCount}, sealedChunks, nil
}

// Fetch and authenticate the complete original bytes under the retained
// receipt. Partial failures must never produce a stream, even when some
// authenticated ciphertext chunks were already read successfully.
func readAuditExportOutput(ctx context.Context, reader *auditpg.Store, key [32]byte, scope auditExportSealScope, req AuditExportRequest) (manifest auditExportManifest, content []byte, err error) {
	sealer, err := newAuditExportArtifactCipher(key, scope)
	if err != nil {
		return manifest, nil, identity.UnavailableError{}
	}
	storageScope := auditExportStorageScope(scope)
	artifact, err := reader.ReadAuditExportArtifact(ctx, storageScope)
	defer clear(artifact.SealedManifest)
	if err != nil {
		return manifest, nil, auditExportPersistenceError(ctx, err)
	}
	plain, err := sealer.openManifest(artifact.SealedManifest)
	defer clear(plain)
	if err != nil {
		return manifest, nil, identity.UnavailableError{}
	}
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil || decoder.Decode(new(any)) != io.EOF || !manifest.valid(req, artifact.ChunkCount) {
		return auditExportManifest{}, nil, identity.UnavailableError{}
	}
	output := make([]byte, int(manifest.Bytes)) // #nosec G115 -- manifest.valid bounded Bytes to 64 MiB above.
	defer func() {
		if err != nil {
			clear(output)
		}
	}()
	for i := range artifact.ChunkCount {
		if ctx.Err() != nil {
			return auditExportManifest{}, nil, ctx.Err()
		}
		sealed, err := reader.ReadAuditExportArtifactChunk(ctx, storageScope, i)
		if err != nil {
			clear(sealed)
			return auditExportManifest{}, nil, auditExportPersistenceError(ctx, err)
		}
		chunk, err := sealer.openChunk(i, sealed)
		clear(sealed)
		start := int(i) * auditExportChunkPlaintextLimit
		dst := output[start:min(start+auditExportChunkPlaintextLimit, len(output))]
		if err != nil || len(chunk) != len(dst) {
			clear(chunk)
			return auditExportManifest{}, nil, identity.UnavailableError{}
		}
		copy(dst, chunk)
		clear(chunk)
	}
	if sha256.Sum256(output) != manifest.Digest {
		return auditExportManifest{}, nil, identity.UnavailableError{}
	}
	return manifest, output, nil
}
