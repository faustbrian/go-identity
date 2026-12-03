package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// PrivacyDownloadStorage is the effect-only reader for private archive storage.
// It must verify the observation's exact ciphertext length and digest and keep
// those bytes immutable until Close. It returns an owned reader at the start,
// or no reader on failure. It never authenticates a caller or serves a route.
type PrivacyDownloadStorage interface {
	OpenPrivacyDownloadArchive(context.Context, kernel.PrivacyDownloadArchive) (io.ReadCloser, error)
}

// PrivacyDownloaderConfig selects one opt-in password-browser download and its
// trusted authority and ciphertext reader. No transport route is enabled.
type PrivacyDownloaderConfig struct {
	Coordinator                          kernel.CoordinatorConfig
	Source                               SessionServiceConfig
	Authorization                        authorization.Service
	PolicyID                             string
	PolicyVersion, AuditRetentionVersion uint64
	Origin, Audience, Issuer             string
	EvidenceKeys                         []identity.PrivacyExportEvidenceKey
	Capabilities                         *capabilitypg.Issuer
	Storage                              PrivacyDownloadStorage
}

func (PrivacyDownloaderConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloaderConfig(redacted)"))
}

func (PrivacyDownloaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloader consumes downloads using the primary command transaction.
// It borrows all providers and starts no workers or background I/O.
type PrivacyDownloader struct {
	pool   *database.Pool
	source *session.SessionService
	config PrivacyDownloaderConfig
}

// NewPrivacyDownloader selects the shipped ordinary password-cookie cohort.
// Organization, anonymous, factor and passkey sessions are not downgraded.
func NewPrivacyDownloader(pool *database.Pool, config PrivacyDownloaderConfig) (*PrivacyDownloader, error) {
	if pool == nil || pool.Raw() == nil || nilIssueDependency(config.Authorization) || nilIssueDependency(config.Source.Validation.Clock) ||
		!scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.AuditRetentionVersion == 0 ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second ||
		config.Source.Profile.AuthenticationMethod != "password" || config.Source.Profile.CredentialKind != identity.CredentialPassword || config.Source.Profile.CredentialOwner != "identity/password" ||
		len(config.EvidenceKeys) == 0 || len(config.EvidenceKeys) > 32 || config.Capabilities == nil || nilIssueDependency(config.Storage) || !scopeID(config.Audience) || config.Issuer == "" {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(config.Origin, config.Audience, session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	config.EvidenceKeys = slices.Clone(config.EvidenceKeys)
	owner := &PrivacyDownloader{pool: pool, source: source, config: config}
	if _, _, err := owner.coordinator(&privacyDownloadPhase{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// PrivacyDownloadRequest binds the original browser and proof to the exact
// export. Origin is the actual admitted request origin, not caller policy.
type PrivacyDownloadRequest struct {
	Source                session.GetRequest
	Origin                string
	ExportID              identity.PrivacyExportJobID
	PublicationGeneration uint64
	Proof                 capability.Proof
}

func (PrivacyDownloadRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadRequest(redacted)"))
}

func (PrivacyDownloadRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloadCurrentRequest selects a job without choosing a publication
// generation. Its presented proof must still match the exact primary-selected
// generation and the original fresh browser session.
type PrivacyDownloadCurrentRequest struct {
	Source   session.GetRequest
	Origin   string
	ExportID identity.PrivacyExportJobID
	Proof    capability.Proof
}

func (PrivacyDownloadCurrentRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadCurrentRequest(redacted)"))
}

func (PrivacyDownloadCurrentRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloadResult contains ciphertext only after acknowledged use. The
// caller owns Ciphertext.Close. Outcome metadata is not a storage locator and
// cannot reopen the stream. Return no stream or byte count on uncertainty.
type PrivacyDownloadResult struct {
	Receipt    identity.CommandResult
	Ciphertext io.ReadCloser
	ByteLength uint64
	plaintext  kernel.PrivacyDownloadPlaintextBinding
}

func (PrivacyDownloadResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadResult(redacted)"))
}

func (PrivacyDownloadResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PlaintextBinding returns the captured metadata for trusted server-side
// decryption only after the same acknowledged download that returns ciphertext.
// Denied, uncertain and zero results have no binding. This is not a new token.
func (r PrivacyDownloadResult) PlaintextBinding() (kernel.PrivacyDownloadPlaintextBinding, bool) {
	if !r.plaintext.Snapshot.Valid() || !r.plaintext.Manifest.Valid() || r.plaintext.MaximumBytes == 0 {
		return kernel.PrivacyDownloadPlaintextBinding{}, false
	}
	return r.plaintext, true
}

type privacyDownloadGenerationMode uint8

const (
	privacyDownloadRequireGeneration privacyDownloadGenerationMode = iota
	privacyDownloadResolveCurrent
)

type privacyDownloadStream struct {
	reader io.Reader
	closer io.Closer
}

func (c privacyDownloadStream) Read(dst []byte) (int, error) {
	n, err := c.reader.Read(dst)
	return n, redactPrivacyDownloadStreamError(err)
}

func (c privacyDownloadStream) Close() error {
	return redactPrivacyDownloadStreamError(c.closer.Close())
}

func redactPrivacyDownloadStreamError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, context.Canceled):
		return identity.CancelledError{}
	case errors.Is(err, context.DeadlineExceeded):
		return identity.DeadlineExceededError{}
	default:
		// A filesystem PathError names the private object. Do not retain its
		// wrapping chain, even for a failure after successful stream release.
		return session.ErrUnavailable
	}
}

// Download verifies and opens a private published archive, spends the exact
// capability with its protected audit, and releases only the retained bounded
// ciphertext. I/O on the external storage provider never runs in SQL Work.
// A caller must not retry a command after an uncertain result expecting bytes.
func (g *PrivacyDownloader) Download(ctx context.Context, req PrivacyDownloadRequest) (PrivacyDownloadResult, error) {
	out, err := g.download(ctx, req, privacyDownloadRequireGeneration, nil, nil)
	return out.ciphertextResult(), err
}

// MatchesBrowser reports whether the configured origin and audience match
// exactly. It is a startup composition check, not session or grant authority.
func (g *PrivacyDownloader) MatchesBrowser(origin, audience string) bool {
	return g != nil && g.source != nil && g.config.Origin == origin && g.config.Audience == audience
}

// DownloadCurrent performs the same protected use and audit, sourcing the
// generation from the authenticated current primary publication rather than
// from an input field or the proof. A successful result is still ciphertext
// for a trusted decryptor, never a browser response.
func (g *PrivacyDownloader) DownloadCurrent(ctx context.Context, req PrivacyDownloadCurrentRequest) (PrivacyDownloadResult, error) {
	out, err := g.download(ctx, req.downloadRequest(), privacyDownloadResolveCurrent, nil, nil)
	return out.ciphertextResult(), err
}

func (g *PrivacyDownloader) download(ctx context.Context, req PrivacyDownloadRequest, mode privacyDownloadGenerationMode, stager PrivacyDownloadStager, admit PrivacyDownloadAdmit) (out privacyDownloadOutcome, err error) {
	var executing identity.CommandBinding
	var ciphertextSource io.ReadCloser
	var staged io.ReadCloser
	defer func() {
		if recover() != nil {
			out, err = privacyDownloadOutcome{}, session.ErrUnavailable
			if executing.CommandID != "" {
				out.receipt = privacyDownloadUnknown(executing)
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
		_ = closePrivacyDownloadStream(staged)
		_ = closePrivacyDownloadStream(ciphertextSource)
	}()
	_, exportErr := identity.ParsePrivacyExportJobID(string(req.ExportID))
	if g == nil || g.source == nil || ctx == nil || req.Origin != g.config.Origin || req.Source.Credential.Kind() != session.CredentialCookie || exportErr != nil ||
		mode == privacyDownloadRequireGeneration && req.PublicationGeneration == 0 {
		return out, session.ErrInvalidInput
	}
	cfg := g.config
	ctx, cancel := context.WithTimeout(ctx, cfg.Coordinator.MaximumDuration)
	defer cancel()
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	if requireFreshPrivacyDownloadSession(observed, cfg.Source.Validation.Clock.Now()) != nil {
		return out, identity.ForbiddenError{}
	}
	source, err := observed.Session.Bindings()
	if err != nil || source.TenantID != req.Source.TenantID {
		return out, identity.ForbiddenError{}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	op := kernel.PrivacyExportDownloadOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: source.TenantID, UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(req.ExportID), PolicyID: cfg.PolicyID, PolicyVersion: cfg.PolicyVersion, CorrelationID: string(id)}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(cfg.PolicyVersion), CorrelationID: binding.CorrelationID, Request: authorization.Request{
		Tenant: authorization.TenantID(binding.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(binding.ActorID), Kind: binding.ActorKind}, Action: authorization.Action(op.OperationID), Resource: authorization.Resource{Type: "privacy_export", ID: authorization.ResourceID(req.ExportID)},
	}}
	if err := (&IssueExecutor{authorize: cfg.Authorization, clock: cfg.Source.Validation.Clock}).allow(ctx, caller); err != nil {
		return out, err
	}
	job := kernel.PrivacyExportWorkerJobKey{TenantID: binding.TenantID, UserID: binding.UserID, ExportID: req.ExportID}
	generation := req.PublicationGeneration
	var archive kernel.PrivacyDownloadArchive
	if mode == privacyDownloadResolveCurrent {
		archive, generation, err = kernel.ObserveCurrentPrivacyDownloadArchive(ctx, g.pool, cfg.EvidenceKeys, job)
	} else {
		archive, err = kernel.ObservePrivacyDownloadArchive(ctx, g.pool, cfg.EvidenceKeys, job, generation)
	}
	if err != nil {
		return out, err
	}
	plaintext, ok := archive.PlaintextBinding()
	if !ok {
		return out, session.ErrUnavailable
	}
	spec, proof, err := cfg.Capabilities.PreparePrivacyExportDownloadConsumptionFromIssued(ctx, g.pool, binding, identity.PrivacyExportDownloadProofSpec{
		Manifest: plaintext.Manifest, PublicationGeneration: generation, SessionID: source.SessionID, SessionVersion: source.Version,
		Origin: cfg.Origin, Audience: cfg.Audience, Issuer: cfg.Issuer,
	}, req.Proof)
	if err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, PrivacyDownloadAdmission{
			TenantID: binding.TenantID, UserID: binding.UserID,
			GrantID: spec.ID, GrantLifetime: spec.ExpiresAt.Sub(spec.IssuedAt),
		}); err != nil {
			return out, err
		}
		now := cfg.Source.Validation.Clock.Now()
		if ctx.Err() != nil || requireFreshPrivacyDownloadSession(observed, now) != nil || !now.Before(spec.ExpiresAt) {
			return out, identity.ForbiddenError{}
		}
	}
	_, ciphertext, ok := archive.StorageBinding()
	if !ok || ciphertext.ByteLength == 0 || ciphertext.ByteLength > math.MaxInt64 {
		return out, session.ErrUnavailable
	}
	ciphertextSource, err = cfg.Storage.OpenPrivacyDownloadArchive(ctx, archive)
	if err != nil {
		return out, readError(ctx, err)
	}
	if nilIssueDependency(ciphertextSource) {
		return out, session.ErrUnavailable
	}
	outputBytes := ciphertext.ByteLength
	if stager == nil {
		staged, ciphertextSource = ciphertextSource, nil
	} else {
		now := cfg.Source.Validation.Clock.Now()
		if ctx.Err() != nil || requireFreshPrivacyDownloadSession(observed, now) != nil || !now.Before(spec.ExpiresAt) {
			return out, identity.ForbiddenError{}
		}
		manifest := plaintext.Manifest.Record()
		if manifest.ArchiveByteLength == 0 || manifest.ArchiveByteLength > math.MaxInt64 || manifest.ArchiveDigest == ([32]byte{}) {
			return out, session.ErrUnavailable
		}
		input := privacyDownloadBorrowedCiphertext{reader: io.LimitReader(ciphertextSource, int64(ciphertext.ByteLength))}
		staged, err = stager.StagePrivacyDownload(ctx, plaintext, input)
		if err != nil {
			return out, readError(ctx, err)
		}
		if nilIssueDependency(staged) {
			return out, session.ErrUnavailable
		}
		sourceToClose := ciphertextSource
		ciphertextSource = nil
		if err := closePrivacyDownloadStream(sourceToClose); err != nil {
			return out, readError(ctx, err)
		}
		outputBytes = manifest.ArchiveByteLength
	}
	now := cfg.Source.Validation.Clock.Now()
	if ctx.Err() != nil || requireFreshPrivacyDownloadSession(observed, now) != nil || !now.Before(spec.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: privacyDownloadFields(spec, proof, ciphertext)})
	if err != nil {
		return out, err
	}
	p := &privacyDownloadPhase{owner: g, command: command, binding: binding, observed: observed, archive: archive, spec: spec, capability: proof}
	coordinator, registry, err := g.coordinator(p)
	if err != nil {
		return out, err
	}
	executing = binding
	out.receipt, err = p.execute(ctx, coordinator, registry, now)
	if err != nil {
		return out, err
	}
	if out.receipt.Binding != binding || out.receipt.Outcome != identity.CommitOutcomeCommitted || out.receipt.Feature == nil ||
		out.receipt.Feature.Operation != op || out.receipt.Feature.BeforeVersion != generation || out.receipt.Feature.AfterVersion != generation || !p.applied {
		return out, session.ErrUnavailable
	}
	now = cfg.Source.Validation.Clock.Now()
	if ctx.Err() != nil || requireFreshPrivacyDownloadSession(observed, now) != nil || !now.Before(spec.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	out.body = privacyDownloadStream{reader: io.LimitReader(staged, int64(outputBytes)), closer: staged}
	out.byteLength, out.plaintext, staged = outputBytes, plaintext, nil
	return out, nil
}

func (g *PrivacyDownloader) coordinator(p *privacyDownloadPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	cfg := g.config
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: cfg.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, p, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: cfg.Authorization, Clock: cfg.Source.Validation.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &policy, &policy
	coordinator, err := kernel.NewCoordinator(g.pool, registry, cfg.Coordinator)
	return coordinator, registry, err
}
