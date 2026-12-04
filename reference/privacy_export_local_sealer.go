package reference

import (
	"context"
	"os"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// LocalPrivacyExportSealerConfig selects the exact native lease store,
// original registered cut readers and a private local archive provider.
// Roots are borrowed and must stay open in exclusive service custody. The
// sealer copies the immutable retained wrapping-key references.
type LocalPrivacyExportSealerConfig struct {
	Store          *kernel.PrivacyExportWorkerStore
	FragmentReader *kernel.PrivacyExportWorkerFragmentReader
	Registry       *kernel.ContributorRegistry
	StagingRoot    *os.Root
	ArchiveRoot    *os.Root
	Envelope       *envelope.Service
	KeyReferences  map[uint32]string
}

// LocalPrivacyExportSealer assembles and durably seals one already leased
// privacy export at a time per invocation. It does not claim jobs, start a
// worker loop, publish the job or enable routes.
type LocalPrivacyExportSealer struct {
	store          *kernel.PrivacyExportWorkerStore
	fragmentReader *kernel.PrivacyExportWorkerFragmentReader
	registry       *kernel.ContributorRegistry
	staging        *os.Root
	archives       *privacyArchiveFileStore
	cipher         *privacyArchiveCipher
}

// NewLocalPrivacyExportSealer enables the local write-fenced provider on
// Darwin and Linux. It validates configuration but processes no export.
func NewLocalPrivacyExportSealer(cfg LocalPrivacyExportSealerConfig) (*LocalPrivacyExportSealer, error) {
	if !localPrivacyExportStorageSupported || cfg.Store == nil || cfg.FragmentReader == nil || cfg.Registry == nil || cfg.StagingRoot == nil {
		return nil, errPrivacyArchiveCipher
	}
	info, err := cfg.StagingRoot.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errPrivacyArchiveCipher
	}
	archives, err := newPrivacyArchiveFileStore(cfg.ArchiveRoot, nil)
	if err != nil {
		return nil, err
	}
	cipher, err := newPrivacyArchiveCipher(cfg.Envelope, cfg.KeyReferences)
	if err != nil {
		return nil, err
	}
	return &LocalPrivacyExportSealer{store: cfg.Store, fragmentReader: cfg.FragmentReader, registry: cfg.Registry,
		staging: cfg.StagingRoot, archives: archives, cipher: cipher}, nil
}

// Seal assembles the entire captured vector, reserves the exact private
// object, installs verified ciphertext behind the write fence, then commits
// the native seal. Keep the same object ID and wrapping-key version across
// retries of the same lease. If the primary already sealed the object, Seal
// confirms existing bytes only; missing storage cannot authorize recreation.
// The caller may publish the returned seal through its native worker store.
func (s *LocalPrivacyExportSealer) Seal(ctx context.Context, lease kernel.PrivacyExportWorkerLease, id kernel.PrivacyExportWorkerObjectID, wrappingKeyVersion uint32) (kernel.PrivacyExportWorkerObjectSeal, error) {
	var zero kernel.PrivacyExportWorkerObjectSeal
	if s == nil || s.cipher == nil || ctx == nil || s.cipher.references[wrappingKeyVersion] == "" {
		return zero, errPrivacyArchiveCipher
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	archive, err := prepareLeasedPrivacyExportArchive(bounded, s.staging, lease, s.store, s.fragmentReader, s.registry)
	if err != nil {
		return zero, err
	}
	defer archive.Close()
	reservation, err := s.store.ReserveObject(bounded, lease, id)
	if err != nil {
		return zero, err
	}
	mode := privacyExportInstallOrRecover
	if reservation.AlreadySealed() {
		mode = privacyExportRequireInstalled
	}
	binding := privacyArchiveCipherBinding{Snapshot: archive.snapshot, KeyVersion: wrappingKeyVersion, MaximumBytes: archive.maximum}
	ciphertext, err := s.archives.completePreparedArchive(bounded, s.staging, privacyArchiveObjectID(id), s.cipher, binding, archive, mode)
	if err != nil {
		return zero, err
	}
	return s.store.SealRenderedObject(bounded, lease, reservation, kernel.PrivacyExportWorkerRenderedArtifact{
		Archive: archive.archive, Fragments: archive.fragments, EncryptionKeyVersion: wrappingKeyVersion,
	}, kernel.PrivacyExportWorkerCiphertextReceipt{ByteLength: ciphertext.Bytes, Digest: ciphertext.Digest})
}

type privacyExportInstallMode uint8

const (
	privacyExportInstallOrRecover privacyExportInstallMode = iota
	privacyExportRequireInstalled
)
