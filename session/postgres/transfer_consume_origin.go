package postgres

import (
	"context"
	"encoding/json"

	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// transferOrigin couples current proof provenance to the exact target flow
// retained by the original committed source. It is not a reservation or live
// source admission. Native execution still checks the capability's liveness,
// the target cookie and every original authority in the owning transaction.
type transferOrigin struct {
	command identity.CommandID
	scope   capabilitypg.SessionTransferScope
	proof   kernel.CapabilityPlan
}

func (g *TransferGenerator) readTransferOrigin(ctx context.Context, tenant identity.TenantID, flow identity.PreAuthTransactionID, proof capability.Proof) (transferOrigin, error) {
	grant, command, replayVersion, err := g.config.Capabilities.ReadIssuanceOrigin(ctx, g.pool, proof, session.SessionTransferConsumeAction)
	if err != nil {
		return transferOrigin{}, err
	}
	payload := grant.Payload()
	if payload.Tenant != string(tenant) || !scopeID(payload.Subject) || !scopeID(payload.Resource) ||
		payload.CorrelationID != string(command) || len(payload.Audiences) != 1 || payload.Audiences[0] != g.config.Target.Audience() {
		return transferOrigin{}, identity.ForbiddenError{}
	}
	phase := &transferGenerationPhase{owner: g}
	x := g.config.TargetPolicyVersion
	c, _, err := g.coordinatorWithPolicy(phase, x)
	if err != nil {
		return transferOrigin{}, err
	}
	user := identity.UserID(payload.Subject)
	q := identity.RecoveryQuery{CommandID: command, TenantID: tenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser,
		OperationID: session.SessionTransferConsumeAction, RecordID: payload.Resource}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(x), CorrelationID: string(command), Request: authorization.Request{
		Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{ID: authorization.SubjectID(user), Kind: authorization.SubjectUser},
		Action: authorization.Action(q.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
	}}
	binding, wire, generation, err := c.QuerySessionTransferOrigin(ctx, q, caller, phase)
	if err != nil {
		return transferOrigin{}, err
	}
	defer clear(wire)
	phase.binding = binding
	aad, err := phase.outputContext(generation)
	if err != nil {
		return transferOrigin{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return transferOrigin{}, identity.UnavailableError{}
	}
	plain, err := g.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return transferOrigin{}, identity.UnavailableError{}
	}
	defer clear(plain)
	var output transferGenerationOutput
	defer func() { clear(output.Checkpoint) }()
	if err := json.Unmarshal(plain, &output); err != nil {
		return transferOrigin{}, identity.UnavailableError{}
	}
	p, s := kernel.CapabilityPlan(output.Grant), output.Scope
	if output.FlowID != flow || s.TenantID != tenant || s.UserID != user || s.SourceSessionID != payload.Resource ||
		s.SourceSessionVersion == 0 || !scopeID(s.SourceFamilyID) || s.SourceFamilyVersion == 0 || s.TargetOrigin != g.config.Target.Origin() || s.TargetAudience != g.config.Target.Audience() ||
		p.CapabilityID != payload.ID || string(p.Purpose) != q.OperationID || p.MaxUses != 1 || p.ReplayKeyVersion != replayVersion ||
		p.ReplayDigest == ([32]byte{}) || p.ProofFingerprint != grant.EnvelopeDigest() || !p.ExpiresAt.Equal(payload.ExpiresAt) ||
		!output.ExpiresAt.Equal(payload.ExpiresAt) || !output.IssuedAt.Equal(payload.IssuedAt) {
		return transferOrigin{}, identity.ForbiddenError{}
	}
	return transferOrigin{command: command, scope: s, proof: p}, nil
}
