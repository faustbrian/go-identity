package postgres

import (
	"context"
	"encoding/base64"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

// ProxyPreviewUnlinkRetirementRequest selects one original associated preview
// artifact. It is not a provider, user or cascade selector. Retain the same
// command, flow, origin and original event for retry or unknown-outcome recovery.
type ProxyPreviewUnlinkRetirementRequest struct {
	CommandID, OriginCommandID identity.CommandID
	FlowID                     identity.PreAuthTransactionID
}

type proxyPreviewUnlinkSource struct {
	owner   *ProxyPreviewService
	scope   unlinkRevocationScope
	receipt identity.AccountUnlinkReceipt
}

// RetireUnlinkedAccountOrigin retires only one selected completed preview
// artifact associated with the exact account/link generation withdrawn by an
// original committed unlink. RetainAccountAssociation and both association and
// preview-retirement histories must already be selected/installed. The existing
// retirement coordinator owns policy, Work, grant disposition, audit, event,
// replay and unknown commit. This does not revoke a session, call a provider,
// retire anonymous production flows, discover other artifacts, or acknowledge
// any lifecycle consumer/cascade. Caller deadlines and the native operation
// budget bound synchronous work; no resources or goroutines are retained.
func (s *ProxyPreviewService) RetireUnlinkedAccountOrigin(ctx context.Context, event outbox.Envelope, request ProxyPreviewUnlinkRetirementRequest) (identity.CommandResult, error) {
	if s == nil || s.signin == nil || s.signin.start == nil || ctx == nil || !s.config.RetainAccountAssociation {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	start := s.signin.start
	work, cancel := context.WithTimeout(ctx, start.config.MaximumDuration)
	defer cancel()
	scope, index, digest, err := decodeProviderUnlinkEnvelope(event)
	if err != nil || scope.TenantID != s.config.TenantID {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	receipt, err := start.directory.ObserveCommittedAccountUnlink(work, kernel.CommittedAccountUnlinkSource{
		TenantID: scope.TenantID, UserID: scope.UserID, AccountID: scope.AccountID, CommandID: scope.CommandID,
		BeforeVersion: scope.BeforeVersion, AfterVersion: scope.AfterVersion, EventID: event.ID, EventIndex: index, CanonicalSHA256: digest,
	})
	if err != nil {
		return identity.CommandResult{}, err
	}
	origin := &proxyPreviewUnlinkSource{owner: s, scope: scope, receipt: receipt}
	op := kernel.OAuthProxyOriginRetirementOperation()
	binding := identity.CommandBinding{CommandID: request.CommandID, TenantID: scope.TenantID, ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount,
		AnonymousFlowID: string(request.FlowID), RecordID: string(request.FlowID), CorrelationID: string(request.OriginCommandID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: start.config.PolicyID, PolicyVersion: start.config.Coordinator.AdmissionPolicy.PolicyVersion}
	command, err := kernel.NewOAuthProxyOriginRetirementCommand(binding, kernel.OAuthProxyRetirePreview, scope.CommandID, receipt.SocialLinkVersion)
	if err != nil {
		return identity.CommandResult{}, err
	}
	phase := &proxyRetirementPhase{kind: kernel.OAuthProxyRetirePreview, schema: start.config.Schema, production: s.config.ProductionDeployment, preview: s.config.Target.Deployment,
		envelopes: start.envelopes, unlink: origin}
	return phase.executeCommand(work, start.pool, start.directory, start.config.Coordinator, command, binding, start.config.AuditRetentionPolicyVersion, false)
}

func (u *proxyPreviewUnlinkSource) covers(ctx context.Context, w kernel.Work, scope kernel.OAuthProxyOriginRetirementScope, l proxyPreviewBindingLocator, b oauth.ProxyOIDCEvidenceBinding) (bool, error) {
	if u == nil || u.owner == nil || scope.TenantID != u.scope.TenantID || scope.SourceCommandID != u.scope.CommandID || scope.SourceVersion != u.receipt.SocialLinkVersion ||
		l.Tenant != scope.TenantID || l.Flow != scope.FlowID || l.OriginCommand != scope.OriginCommandID || b.TenantID != scope.TenantID || b.TransactionID != scope.FlowID || b.CommandID != scope.OriginCommandID {
		return false, identity.ForbiddenError{}
	}
	if !u.owner.matchesUnlinkedPreviewOriginal(b) {
		return false, identity.ForbiddenError{}
	}
	origin, _ := base64.RawURLEncoding.DecodeString(string(l.OriginCommand))
	callback, _ := base64.RawURLEncoding.DecodeString(string(l.CallbackCommand))
	var a proxyPreviewAssociation
	var user, account, accountVersion, linkVersion, generation string
	if err := readRetirementCustody(ctx, w, proxyPreviewUnlinkAssociationSQL(u.owner.signin.start.config.Schema), []any{string(l.Tenant), string(l.Flow), origin, callback},
		&user, &account, &accountVersion, &linkVersion, &generation); err != nil {
		return false, err
	}
	a.user, a.account = identity.UserID(user), identity.AccountID(account)
	a.tenant, a.flow, a.origin, a.callback = l.Tenant, l.Flow, l.OriginCommand, l.CallbackCommand
	var err error
	a.accountVersion, err = strconv.ParseUint(accountVersion, 10, 64)
	if err != nil {
		return false, identity.ForbiddenError{}
	}
	a.linkVersion, err = strconv.ParseUint(linkVersion, 10, 64)
	if err != nil {
		return false, identity.ForbiddenError{}
	}
	a.generation, err = strconv.ParseUint(generation, 10, 64)
	if err != nil {
		return false, identity.ForbiddenError{}
	}
	return proxyPreviewUnlinkAssociationMatches(a, u.scope, u.receipt), nil
}

func (s *ProxyPreviewService) matchesUnlinkedPreviewOriginal(b oauth.ProxyOIDCEvidenceBinding) bool {
	// The completed original was authenticated from retained encrypted custody.
	// Its exact account/link generation, not today's provider registration,
	// determines whether the committed unlink covers it.
	c := s.config
	return b.TenantID == c.TenantID && b.ProductionDeployment == c.ProductionDeployment && b.PreviewDeployment == c.Target.Deployment &&
		b.PreviewOrigin == c.Target.Origin && b.PreviewRedirect == c.Target.Redirect && b.Recipient == c.Target.Recipient
}

func proxyPreviewUnlinkAssociationSQL(schema string) string {
	return `SELECT user_id,account_id,account_version::text,social_link_version::text,preparation_generation::text
 FROM ` + rpQuotedSchema(schema) + `.proxy_preview_account_associations
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_command_id=$3 AND callback_command_id=$4`
}
