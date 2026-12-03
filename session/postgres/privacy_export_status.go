package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

const privacyExportStatusAction = "identity.privacy-export.status"

// PrivacyExportStatusReaderConfig selects the ordinary password-cookie
// profile and exact HTTPS origin. Worker supplies the same primary archive
// profile and retained evidence keys used by the selected export worker.
// No worker is started. Session validation bounds the entire status request;
// the worker's own archive-read budget can narrow but never extend it.
type PrivacyExportStatusReaderConfig struct {
	Source        SessionServiceConfig
	Authorization authorization.Service
	PolicyVersion uint64
	Origin        string
	Worker        kernel.PrivacyExportWorkerStoreConfig
}

// Format hides trusted configuration and retained evidence keys.
func (PrivacyExportStatusReaderConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportStatusReaderConfig(redacted)"))
}

// MarshalJSON prevents serialization of retained configuration.
func (PrivacyExportStatusReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyExportStatusReader observes only the original authenticated owner's
// export. It does not issue credentials, touch activity, or mutate the job.
type PrivacyExportStatusReader struct {
	source        *session.SessionService
	worker        *kernel.PrivacyExportWorkerStore
	policy        IssueExecutor
	policyVersion uint64
	origin        string
	timeout       time.Duration
}

// NewPrivacyExportStatusReader constructs both native readers from the same
// caller-owned primary pool. Other transport or authority profiles fail closed.
func NewPrivacyExportStatusReader(pool *database.Pool, config PrivacyExportStatusReaderConfig) (*PrivacyExportStatusReader, error) {
	if nilIssueDependency(config.Authorization) || nilIssueDependency(config.Source.Validation.Clock) ||
		config.PolicyVersion == 0 || config.Source.Profile.AuthenticationMethod != "password" ||
		config.Source.Profile.CredentialKind != identity.CredentialPassword || config.Source.Profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(config.Origin, config.Source.Validation.Audience, session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	worker, err := kernel.NewPrivacyExportWorkerStore(pool, config.Worker)
	if err != nil {
		return nil, err
	}
	return &PrivacyExportStatusReader{
		source: source, worker: worker, policy: IssueExecutor{authorize: config.Authorization, clock: config.Source.Validation.Clock},
		policyVersion: config.PolicyVersion, origin: config.Origin, timeout: config.Source.Validation.MaximumDuration,
	}, nil
}

// Format prevents diagnostics from traversing retained evidence or policy.
func (g *PrivacyExportStatusReader) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportStatusReader(redacted)"))
}

// MatchesBrowser checks startup composition; it establishes no user authority.
func (g *PrivacyExportStatusReader) MatchesBrowser(origin string) bool {
	return g != nil && g.source != nil && g.origin == origin
}

// PrivacyExportStatusRequest borrows an ordinary password cookie. Scope comes
// from its current session, not a requester-supplied user identifier.
type PrivacyExportStatusRequest struct {
	Source   session.GetRequest
	Origin   string
	ExportID identity.PrivacyExportJobID
}

// Format redacts browser credentials and correlated request metadata.
func (PrivacyExportStatusRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportStatusRequest(redacted)"))
}

// MarshalJSON prevents serialization of borrowed credentials.
func (PrivacyExportStatusRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Status returns the current redacted job state to the original fresh owner.
func (g *PrivacyExportStatusReader) Status(ctx context.Context, req PrivacyExportStatusRequest) (identity.PrivacyExportStatusResult, error) {
	return g.status(ctx, req, nil)
}

// StatusAdmitted adds the caller's trusted per-subject admission after
// verifying the original session and policy, before reading any export.
func (g *PrivacyExportStatusReader) StatusAdmitted(ctx context.Context, req PrivacyExportStatusRequest, admit func(context.Context, identity.TenantID, identity.UserID) error) (identity.PrivacyExportStatusResult, error) {
	if admit == nil {
		return identity.PrivacyExportStatusResult{}, session.ErrInvalidInput
	}
	return g.status(ctx, req, admit)
}

func (g *PrivacyExportStatusReader) status(ctx context.Context, req PrivacyExportStatusRequest, admit func(context.Context, identity.TenantID, identity.UserID) error) (out identity.PrivacyExportStatusResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = identity.PrivacyExportStatusResult{}, session.ErrUnavailable
		}
	}()
	_, exportErr := identity.ParsePrivacyExportJobID(string(req.ExportID))
	if g == nil || g.source == nil || ctx == nil || req.Origin != g.origin || req.Source.Credential.Kind() != session.CredentialCookie || exportErr != nil {
		return out, session.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	if !observed.Authenticated {
		return out, session.ErrUnauthenticated
	}
	original, err := observed.Session.Bindings()
	if err != nil || original.TenantID != req.Source.TenantID {
		return out, identity.ForbiddenError{}
	}
	if err := requireFreshPrivacyDownloadSession(observed, g.policy.clock.Now()); err != nil {
		return out, err
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	policy := authorization.DecisionContext{PolicyRevision: authorization.Revision(g.policyVersion), CorrelationID: string(id), Request: authorization.Request{
		Tenant: authorization.TenantID(original.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(original.UserID), Kind: authorization.SubjectUser},
		Action: privacyExportStatusAction, Resource: authorization.Resource{Type: "privacy_export", ID: authorization.ResourceID(req.ExportID)},
	}}
	if err := g.policy.allow(ctx, policy); err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, original.TenantID, original.UserID); err != nil {
			return out, err
		}
	}
	if err := requireFreshPrivacyDownloadSession(observed, g.policy.clock.Now()); err != nil {
		return out, err
	}
	result, err := g.worker.ReadPrivacyExportStatus(ctx, kernel.PrivacyExportWorkerJobKey{TenantID: original.TenantID, UserID: original.UserID, ExportID: req.ExportID})
	if err != nil {
		return out, err
	}
	if err := g.policy.allow(ctx, policy); err != nil {
		return out, err
	}
	current, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	if err := ctx.Err(); err != nil {
		return out, readError(ctx, err)
	}
	now := g.policy.clock.Now()
	// The second primary read can deny but may never extend the original
	// evidence or replace the cookie with a newly authenticated session.
	if requireFreshPrivacyDownloadSession(observed, now) != nil || requireFreshPrivacyDownloadSession(current, now) != nil ||
		!samePrivacyExportStatusSession(original, current.Session) {
		return out, identity.ForbiddenError{}
	}
	return result, nil
}

func samePrivacyExportStatusSession(prior session.SessionSpec, current session.Session) bool {
	next, err := current.Bindings()
	if err != nil || prior.Authority.CompareCurrent(next.Authority) != nil {
		return false
	}
	prior.Authority, next.Authority = session.AuthoritySnapshot{}, session.AuthoritySnapshot{}
	return prior == next
}
