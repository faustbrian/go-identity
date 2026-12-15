package postgres

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type bearerIssueOrigin struct {
	capsule bearerAuthorizeCapsule
	plan    kernel.CapabilityPlan
	digest  string
}

func (s *BearerIssuer) readOrigin(ctx context.Context, proof capability.Proof) (bearerIssueOrigin, error) {
	g := s.authorizer
	grant, command, replayVersion, err := g.config.Capabilities.ReadIssuanceOrigin(ctx, g.pool, proof, session.BearerIssuanceCapabilityPurpose)
	if err != nil {
		return bearerIssueOrigin{}, err
	}
	payload := grant.Payload()
	if !scopeID(payload.Tenant) || !scopeID(payload.Subject) || !scopeID(payload.Resource) || payload.CorrelationID != "" {
		return bearerIssueOrigin{}, identity.ForbiddenError{}
	}
	op := kernel.SessionBearerAuthorizeRegistration().Operation
	p := &bearerAuthorizePhase{owner: g, binding: identity.CommandBinding{CommandID: command, TenantID: identity.TenantID(payload.Tenant), UserID: identity.UserID(payload.Subject), ActorID: identity.ActorID(payload.Subject), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: payload.Resource, PolicyID: g.config.Execution.PolicyID, PolicyVersion: g.config.Execution.PolicyVersion, CorrelationID: string(command)}}
	c, _, err := g.coordinator(p)
	if err != nil {
		return bearerIssueOrigin{}, err
	}
	receipt, err := c.RecoverFeatureCommand(ctx, p.query(), p.caller())
	if err != nil {
		return bearerIssueOrigin{}, err
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding != p.binding || receipt.Feature == nil || receipt.Feature.Operation != op {
		return bearerIssueOrigin{}, identity.ForbiddenError{}
	}
	wire, generation, err := c.QueryFeaturePreparation(ctx, p.query(), p.caller(), kernel.SessionBearerAuthorizeRegistration(), p)
	if err != nil {
		return bearerIssueOrigin{}, err
	}
	defer clear(wire)
	aad, err := p.outputContext(generation)
	if err != nil {
		return bearerIssueOrigin{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return bearerIssueOrigin{}, session.ErrUnavailable
	}
	plain, err := g.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return bearerIssueOrigin{}, session.ErrUnavailable
	}
	defer clear(plain)
	var output bearerAuthorizeOutput
	defer func() { clear(output.Checkpoint) }()
	if json.Unmarshal(plain, &output) != nil {
		return bearerIssueOrigin{}, session.ErrUnavailable
	}
	capsule := output.Capsule
	expected, err := capsule.payload(g.config.Issuer)
	if err != nil || capsule.Binding != p.binding || capsule.SourceOrigin != g.config.SourceOrigin || capsule.Origin != g.config.Target.Origin() || capsule.Audience != g.config.Target.Audience() || capsule.Transport != g.config.Target.Transport() || capsule.Decision == "" || capsule.LifetimeMicroseconds < 1_000_000 || capsule.LifetimeMicroseconds > 900_000_000 || !capsule.BearerExpiresAt.After(capsule.IssuedAt) {
		return bearerIssueOrigin{}, identity.ForbiddenError{}
	}
	if payload.Version != expected.Version || payload.Issuer != expected.Issuer || payload.Tenant != expected.Tenant || payload.Subject != expected.Subject || payload.Resource != expected.Resource || payload.Operation != expected.Operation || payload.Bearer || payload.MaxUses != 1 || !slices.Equal(payload.Audiences, expected.Audiences) || len(payload.Caveats) != 1 || payload.Caveats[bearerAuthorizeScopeCaveat] != expected.Caveats[bearerAuthorizeScopeCaveat] || !payload.IssuedAt.Equal(expected.IssuedAt) || !payload.NotBefore.Equal(expected.NotBefore) || !payload.ExpiresAt.Equal(expected.ExpiresAt) {
		return bearerIssueOrigin{}, identity.ForbiddenError{}
	}
	plan := kernel.CapabilityPlan(output.Grant)
	if plan.CapabilityID != payload.ID || string(plan.Purpose) != session.BearerIssuanceCapabilityPurpose || plan.MaxUses != 1 || plan.ReplayKeyVersion != replayVersion || plan.ProofFingerprint != grant.EnvelopeDigest() || plan.ReplayDigest == ([32]byte{}) || !plan.ExpiresAt.Equal(payload.ExpiresAt) {
		return bearerIssueOrigin{}, identity.ForbiddenError{}
	}
	source, err := decodeRecord([]byte(capsule.Source))
	if err != nil {
		return bearerIssueOrigin{}, session.ErrUnavailable
	}
	spec, err := source.Bindings()
	if err != nil || spec.SessionID != p.binding.RecordID || spec.TenantID != p.binding.TenantID || spec.UserID != p.binding.UserID || spec.Audience != capsule.Audience || receipt.Feature.BeforeVersion != spec.Version || receipt.Feature.AfterVersion != spec.Version {
		return bearerIssueOrigin{}, identity.ForbiddenError{}
	}
	if _, _, _, err := OriginalSessionAdmission(g.config.Source.Profile, source, p.binding); err != nil {
		return bearerIssueOrigin{}, err
	}
	return bearerIssueOrigin{capsule: capsule, plan: plan, digest: expected.Caveats[bearerAuthorizeScopeCaveat]}, nil
}
