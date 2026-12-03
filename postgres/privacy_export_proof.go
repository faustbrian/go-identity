package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// The registered capability.issuance owner handles both original native
// provenance and proof verification. The coordinator does not own replay
// keys or query the capability adapter's private storage representation.
type privacyExportCapabilityIssuer interface {
	Contributor
	ReadIssuanceOrigin(context.Context, *database.Pool, capability.Proof, capability.Purpose) (capability.Grant, identity.CommandID, uint32, error)
	PreparePrivacyExportConsumption(context.Context, identity.Command, capability.Proof, uint32) (CapabilityPlan, error)
}

func validNativePrivacyCapabilityBinding(binding identity.CommandBinding) bool {
	if binding.OperationID != privacyExportRequestOperation {
		return false
	}
	probe := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeInProgress, RetryAfter: time.Microsecond}
	return probe.Validate() == nil
}

// preparePrivacyExportCapability resolves the signed command's original
// cryptographic custody before opening Work. The native capability row and
// committed password-verification journal must agree on original issuance.
// Only then does it freeze the proven retained replay version. It cannot reserve,
// consume, issue, renew or transfer the original proof. The capability
// participant must still enforce current primary state in the transaction.
func (c *Coordinator) preparePrivacyExportCapability(ctx context.Context, command identity.Command) (plan CapabilityPlan, err error) {
	zero := CapabilityPlan{}
	if c == nil || c.registry == nil || c.pool == nil || c.maximumDuration <= 0 || ctx == nil {
		return zero, invalidPlan()
	}
	request, hasRequest := command.RequestPrivacyExport()
	proof, hasProof := command.PrivacyExportProof()
	if !hasRequest || !hasProof || !validNativePrivacyCapabilityBinding(request.Binding) {
		return zero, identity.ForbiddenError{}
	}
	entries, err := c.registry.selectContributors([]ContributorDescriptor{{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1}})
	if err != nil {
		return zero, invalidPlan()
	}
	issuer, ok := entries[0].contributor.(privacyExportCapabilityIssuer)
	if !ok || nilContributor(issuer) {
		return zero, invalidPlan()
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			plan, err = zero, identity.UnavailableError{}
		}
		if cause := bounded.Err(); cause != nil {
			plan, err = zero, readFailure(bounded, cause)
		}
	}()
	if err := bounded.Err(); err != nil {
		return zero, readFailure(bounded, err)
	}
	// Reserved or terminal rows can still prove issuance for exact retry.
	// Unlike a validity read, this call is not permission to consume a use.
	grant, origin, replayVersion, err := issuer.ReadIssuanceOrigin(bounded, c.pool, proof, privacyExportRequestOperation)
	if err != nil {
		_, _, _, safe := abortClassification(err)
		return zero, safe
	}
	if err := bounded.Err(); err != nil {
		return zero, readFailure(bounded, err)
	}
	envelope := request.Proof.EnvelopeDigest()
	if _, err := identity.ParseCommandID(string(origin)); err != nil || origin == request.Binding.CommandID || replayVersion == 0 || envelope == ([32]byte{}) || grant.EnvelopeDigest() != envelope {
		return zero, identity.ForbiddenError{}
	}
	if err := c.requirePrivacyExportPasswordOrigin(bounded, request, origin, replayVersion); err != nil {
		return zero, err
	}
	plan, err = issuer.PreparePrivacyExportConsumption(bounded, command, proof, replayVersion)
	if err != nil {
		_, _, _, safe := abortClassification(err)
		return zero, safe
	}
	signed := request.Proof.Payload()
	if validateCapabilityPlan(request.Binding, &plan) != nil || plan.ReplayKeyVersion != replayVersion || plan.ProofFingerprint != envelope ||
		plan.CapabilityID != signed.ID || plan.MaxUses != signed.MaxUses || !plan.ExpiresAt.Equal(signed.ExpiresAt) {
		return zero, invalidPlan()
	}
	return plan, nil
}
