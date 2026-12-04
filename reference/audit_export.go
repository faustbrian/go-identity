package reference

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// AuditExport returns an owned, bounded JSON Lines or CSV stream only after
// its protected audit and encrypted result are durably committed. It checks
// the original fresh cookie, CSRF, registered reason and live grants on every
// call, including exact keyed retries. Close the returned stream after use.
func (f AuditInvestigator) AuditExport(ctx context.Context, req AuditExportRequest) (AuditExportResult, error) {
	return f.auditExport(ctx, req, nil)
}

func (f AuditInvestigator) auditExport(ctx context.Context, req AuditExportRequest, admit func(context.Context, identity.UserID) error) (out AuditExportResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AuditExportResult{}, identity.UnavailableError{}
		}
	}()
	intent, err := auditExportRequestIntent(req)
	if err != nil {
		return out, err
	}
	ctx, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	g := f.state.features.auditInvestigation
	if g == nil || g.export == nil {
		return out, identity.UnavailableError{}
	}
	if _, ok := g.export.reasons[req.Reason]; !ok {
		return out, identity.InvalidInputError{Field: "audit_export_reason"}
	}
	if f.state.tenants[string(req.TenantID)] == nil || f.credential.Kind() != session.CredentialCookie {
		return out, session.ErrUnauthenticated
	}
	ctx, cancel := context.WithTimeout(ctx, g.config.MaximumDuration)
	defer cancel()
	source := session.GetRequest{TenantID: req.TenantID, Credential: f.credential}
	observed, err := g.session.Get(ctx, source)
	if err != nil {
		return out, err
	}
	if !observed.Authenticated {
		return out, session.ErrUnauthenticated
	}
	original, err := observed.Session.Bindings()
	if err != nil || original.TenantID != req.TenantID || !freshAuditInvestigator(observed, g.clock()) {
		return out, identity.ForbiddenError{}
	}
	if err := g.export.session.CheckAuditExportCSRF(observed.Session, req.CSRF); err != nil {
		return out, err
	}
	accessID, err := identity.NewCommandID()
	if err != nil {
		return out, identity.UnavailableError{}
	}
	requestDigest, err := auditExportRequestDigest(g.config.DigestKey, req)
	if err != nil {
		return out, err
	}
	a := auditExportAccess{export: auditReadAccess{owner: g, original: original, id: accessID, action: auditExportAction,
		eventInvestigation: req.InvestigationID, eventReason: req.Reason},
		investigation: req.InvestigationID, anchor: g.clock().UTC().Truncate(time.Microsecond)}
	defer func() {
		if _, denied := errors.AsType[identity.ForbiddenError](err); denied {
			// Use the original-cookie actor and keyed intent, not the withheld
			// records. The existing spool signals and retains append failures
			// without replacing the denial or disclosing the artifact.
			_ = a.export.appendEvidence(ctx, audit.OutcomeDenied, auditExportEvidenceDigest(req.QueryDigest, requestDigest), 0, 0)
		}
	}()
	if err := a.requireTarget(ctx); err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, original.UserID); err != nil {
			return out, err
		}
	}
	if err := a.readIntent(ctx, req); err != nil {
		return out, err
	}
	cursorScope, err := auditExportCursorScope(req, original, g.config.PolicyVersion)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	fields, ok := intent.Fields()
	if !ok {
		return out, identity.UnavailableError{}
	}
	intent, err = identity.NewRequestIntent(append(fields, identity.FeatureField{Name: "export.original-session", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: cursorScope[:]}}))
	if err != nil {
		return out, err
	}
	return g.export.execute(ctx, req, intent, requestDigest, cursorScope, a, source, observed)
}

func (s *auditExportService) execute(ctx context.Context, req AuditExportRequest, intent identity.RequestIntent, digest, cursorScope [32]byte, a auditExportAccess, source session.GetRequest, observed session.GetResult) (AuditExportResult, error) {
	zero := AuditExportResult{}
	coord, registry, p, err := s.coordinator()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	original := a.export.original
	caller := authorization.DecisionContext{PolicyRevision: a.intent.PolicyVersion, Request: authorization.Request{Tenant: authorization.TenantID(req.TenantID),
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(original.UserID)}, Action: auditExportAction}}
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: auditExportAction}
	key, err := coord.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: req.TenantID, ActorID: identity.ActorID(original.UserID), ActorKind: authorization.SubjectUser,
		Method: "POST", RouteID: auditExportAction}, req.IdempotencyKey, intent, caller)
	if err != nil {
		return zero, err
	}
	binding := auditExportBinding(key.CommandID, a, s.config.PolicyID)
	a.export.id = key.CommandID
	p.guard = func(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor) error {
		return s.session.RequireAuditExportSession(ctx, w, owner, observed, req.CSRF)
	}
	q := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind,
		OperationID: binding.OperationID, RecordID: binding.RecordID}
	caller.CorrelationID = binding.CorrelationID
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(original.UserID)}
	history, err := coord.ObserveCommandAdmission(ctx, q, caller)
	if err != nil || history.Validate() != nil {
		if err != nil {
			return zero, err
		}
		return zero, identity.UnavailableError{}
	}
	var result identity.CommandResult
	if !history.Absent {
		result, err = coord.RecoverFeatureCommand(ctx, q, caller)
	} else {
		result, err = s.createArtifact(ctx, req, digest, cursorScope, a, binding, coord, registry, p)
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			if h, observeErr := coord.ObserveCommandAdmission(ctx, q, caller); observeErr == nil && h.Validate() == nil && !h.Absent {
				result, err = coord.RecoverFeatureCommand(ctx, q, caller)
			}
		}
	}
	if err != nil {
		return zero, err
	}
	if result.Validate() != nil || result.Binding != binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		*result.Feature != (identity.FeatureReceipt{Operation: kernel.AuditExportRegistration().Operation, BeforeVersion: 1, AfterVersion: 1}) || !identity.AuditID(result.AuditEventID).Valid() {
		return zero, identity.UnavailableError{}
	}
	scope := auditExportScopeFor(binding, req, digest, identity.AuditID(result.AuditEventID))
	manifest, content, err := readAuditExportOutput(ctx, a.export.owner.reader, a.export.owner.config.DigestKey, scope, req)
	if err != nil {
		return zero, err
	}
	owned := false
	defer func() {
		if !owned {
			clear(content)
		}
	}()
	a.anchor = manifest.Anchor
	grants, err := auditExportDisclosures(ctx, content, manifest, a.intent.Query.Projection.Fields)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if err := a.requireDisclosed(ctx, grants); err != nil {
		return zero, err
	}
	if err := a.export.recheckSession(ctx, source, observed); err != nil {
		return zero, err
	}
	owned = true
	return AuditExportResult{Stream: &auditExportStream{reader: bytes.NewReader(content), content: content}, ContentLength: manifest.Bytes,
		ContentDigest: manifest.Digest, ContinuationCursor: manifest.Continuation, AuditID: scope.AuditID}, nil
}

func (s *auditExportService) createArtifact(ctx context.Context, req AuditExportRequest, digest, cursorScope [32]byte, a auditExportAccess, binding identity.CommandBinding,
	coord *kernel.Coordinator, registry *kernel.ContributorRegistry, p *auditExportExecution) (identity.CommandResult, error) {
	zero := identity.CommandResult{}
	g := a.export.owner
	var start auditListPosition
	if req.Cursor != "" {
		var err error
		start, a.anchor, err = openAuditExportCursor(g.config.DigestKey, cursorScope, g.clock(), req.Cursor)
		if err != nil {
			return zero, identity.InvalidInputError{Field: "audit_export_cursor"}
		}
	}
	if err := a.requireSelection(ctx); err != nil {
		return zero, err
	}
	fields := a.intent.Query.Projection.Fields
	grants := make(map[string]auditSearchGrant)
	draft, err := collectAuditExport(ctx, req, fields, start, a.fetch, func(ctx context.Context, record audit.Record) (AuditProjection, bool, error) {
		event := record.Action()
		if !validAuditReadLabel(event) {
			return AuditProjection{}, false, nil
		}
		grant, ok := grants[event]
		if !ok {
			var err error
			grant, err = a.grant(ctx, event)
			if err != nil {
				return AuditProjection{}, false, err
			}
			grants[event] = grant
		}
		if !grant.event {
			return AuditProjection{}, false, nil
		}
		return projectAuditSearchRecord(record, fields, grant), true, nil
	})
	if err != nil {
		return zero, err
	}
	defer clear(draft.content)
	manifest := auditExportManifest{Version: 1, Format: req.Format, Records: draft.records, Bytes: uint64(len(draft.content)), Digest: draft.digest, Anchor: a.anchor,
		UserResources: draft.userResources}
	if draft.next != (auditListPosition{}) {
		manifest.Continuation, err = sealAuditExportCursor(g.config.DigestKey, cursorScope, g.clock(), a.anchor, draft.next)
		if err != nil {
			return zero, identity.UnavailableError{}
		}
	}
	disclosed, err := auditExportDisclosures(ctx, draft.content, manifest, fields)
	if err != nil {
		return zero, err
	}
	if err := a.requireDisclosed(ctx, disclosed); err != nil {
		return zero, err
	}
	auditID, err := identity.NewSubjectID()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	scope := auditExportScopeFor(binding, req, digest, identity.AuditID(auditID))
	p.storage, p.chunks, err = sealAuditExportOutput(ctx, g.config.DigestKey, scope, req, manifest, draft.content)
	if err != nil {
		return zero, err
	}
	defer clear(p.storage.SealedManifest)
	defer func() {
		for _, chunk := range p.chunks {
			clear(chunk)
		}
	}()
	p.evidence = kernel.AuditExportEvidence{AuditID: scope.AuditID, Reason: req.Reason, QueryProjectionDigest: auditExportEvidenceDigest(req.QueryDigest, digest),
		RecordCount: manifest.Records, ByteCount: manifest.Bytes}
	plan, err := p.prepare(binding, digest, s.config.RetentionPolicyVersion, registry)
	if err != nil {
		return zero, err
	}
	plan, err = coord.PrepareCommandPlan(binding, p.command, plan)
	if err != nil {
		return zero, err
	}
	reservation, result, err := coord.ReserveCommand(ctx, binding, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	return p.commit(ctx, coord, reservation)
}

func auditExportScopeFor(binding identity.CommandBinding, req AuditExportRequest, requestDigest [32]byte, id identity.AuditID) auditExportSealScope {
	return auditExportSealScope{TenantID: binding.TenantID, ActorID: binding.UserID, CommandID: binding.CommandID, InvestigationID: req.InvestigationID,
		AuditID: id, QueryDigest: req.QueryDigest, RequestDigest: requestDigest}
}

type auditExportStream struct {
	reader  *bytes.Reader
	content []byte
}

func (*auditExportStream) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditExportStream(redacted)"))
}

func (s *auditExportStream) Read(b []byte) (int, error) {
	if s.reader == nil {
		return 0, io.ErrClosedPipe
	}
	return s.reader.Read(b)
}

func (s *auditExportStream) Close() error {
	clear(s.content)
	s.content, s.reader = nil, nil
	return nil
}
