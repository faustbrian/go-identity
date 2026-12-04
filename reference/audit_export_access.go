package reference

import (
	"context"
	"errors"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
)

const auditExportAction = "identity.audit.export"

type auditExportAccess struct {
	export        auditReadAccess
	investigation identity.InvestigationID
	intent        auditInvestigationIntent
	anchor        time.Time
}

func (a auditExportAccess) requireTarget(ctx context.Context) error {
	for _, target := range [...]string{string(a.export.original.TenantID), string(a.investigation)} {
		allowed, err := a.export.searchAllowed(ctx, "audit_investigation", target, "", a.anchor)
		if err != nil || !allowed {
			return prohibitedAuditRead(err)
		}
	}
	return nil
}

// Reopening the exact sealed query does not give the export the original read
// grant. That grant and the new export grant are checked independently.
func (a *auditExportAccess) readIntent(ctx context.Context, req AuditExportRequest) error {
	if a.investigation != req.InvestigationID || a.export.original.TenantID != req.TenantID {
		return identity.ForbiddenError{}
	}
	if err := a.requireTarget(ctx); err != nil {
		return err
	}
	binding := auditInvestigationBinding{TenantID: req.TenantID, Investigator: a.export.original.UserID,
		InvestigationID: req.InvestigationID, AuditRecordID: identity.AuditID(req.InvestigationID), QueryDigest: req.QueryDigest}
	retained, err := a.export.owner.reader.ReadInvestigationIntent(ctx, string(binding.TenantID), string(binding.InvestigationID), string(binding.Investigator), binding.QueryDigest)
	defer clear(retained.Sealed)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, auditpg.ErrInvestigationIntentNotFound) {
		return identity.ForbiddenError{}
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if retained.AuditRecordID != string(binding.AuditRecordID) {
		return identity.UnavailableError{}
	}
	a.intent, err = openAuditInvestigationIntent(a.export.owner.config.DigestKey, binding, retained.Sealed)
	if err != nil {
		return identity.UnavailableError{}
	}
	return a.requireSelection(ctx)
}

func (a auditExportAccess) original() auditReadAccess {
	original := a.export
	original.action = a.intent.Operation
	return original
}

func (a auditExportAccess) requireSelection(ctx context.Context) error {
	if a.intent.PolicyVersion != a.export.owner.config.PolicyVersion || a.intent.Query.TenantID != a.export.original.TenantID ||
		a.intent.AuthorizedAt.IsZero() || a.intent.AuthorizedAt.After(a.export.owner.clock()) {
		return identity.ForbiddenError{}
	}
	if err := a.requireTarget(ctx); err != nil {
		return err
	}
	original := a.original()
	switch original.action {
	case auditSearchAction:
		return original.requireSearchSelection(ctx, a.intent.Query, a.intent.AuthorizedAt)
	case auditListAction:
		allowed, err := original.searchAllowed(ctx, "audit_investigation", string(a.intent.Query.TenantID), "", a.intent.AuthorizedAt)
		if err != nil || !allowed {
			return prohibitedAuditRead(err)
		}
		return nil
	default:
		return identity.ForbiddenError{}
	}
}

func (a auditExportAccess) grant(ctx context.Context, event string) (auditSearchGrant, error) {
	fields := a.intent.Query.Projection.Fields
	read, err := a.original().searchGrant(ctx, event, fields, a.intent.AuthorizedAt)
	if err != nil || !read.event {
		return auditSearchGrant{}, err
	}
	export, err := a.export.searchGrant(ctx, event, fields, a.anchor)
	if err != nil || !export.event {
		return auditSearchGrant{}, err
	}
	return auditSearchGrant{event: true, actor: read.actor && export.actor, subject: read.subject && export.subject,
		resource: read.resource && export.resource}, nil
}

func (a auditExportAccess) requireDisclosed(ctx context.Context, disclosed map[string]auditSearchGrant) error {
	if err := a.requireSelection(ctx); err != nil {
		return err
	}
	for event, previous := range disclosed {
		current, err := a.grant(ctx, event)
		if err != nil || !current.event || previous.actor && !current.actor || previous.subject && !current.subject || previous.resource && !current.resource {
			return prohibitedAuditRead(err)
		}
	}
	return nil
}

// Keep the stored page size, predicates and recording bounds invariant across
// traversal. Neither the export byte limit nor a segment's emitted count is a
// parameter of the committed storage snapshot.
func (a auditExportAccess) fetch(ctx context.Context, position auditListPosition) (auditpg.CommittedExportPage, error) {
	input := a.intent.Query
	var base audit.Query
	var empty bool
	var err error
	var predicates *auditpg.IndexedQueryPredicates
	switch a.intent.Operation {
	case auditListAction:
		base, empty, err = newAuditListQuery(AuditListRequest{TenantID: input.TenantID, From: input.From, To: input.To, Limit: input.Limit})
	case auditSearchAction:
		_, base, empty, err = normalizeAuditSearch(input)
		indexed := searchStoragePredicates(input.Predicates)
		predicates = &indexed
	default:
		return auditpg.CommittedExportPage{}, identity.UnavailableError{}
	}
	if err != nil {
		return auditpg.CommittedExportPage{}, identity.UnavailableError{}
	}
	if !position.after.IsZero() {
		if empty || position.after.RecordedAt().Before(base.From()) || position.after.RecordedAt().After(base.Through()) {
			return auditpg.CommittedExportPage{}, auditpg.ErrQuerySnapshotInvalid
		}
		base, err = audit.NewQuery(audit.QueryInput{Tenant: base.Tenant(), From: base.From(), Through: base.Through(), Limit: input.Limit, After: position.after})
		if err != nil {
			return auditpg.CommittedExportPage{}, identity.UnavailableError{}
		}
	}
	if empty {
		return auditpg.CommittedExportPage{}, nil
	}
	return a.export.owner.reader.QueryCommittedExport(ctx, base, auditpg.QuerySnapshotHandle(position.snapshot), predicates)
}
