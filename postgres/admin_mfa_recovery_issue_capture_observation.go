package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func adminMFARecoveryIssueCaptureObservationSpec(command identity.Command) (identity.FeatureCommandSpec, bool) {
	spec, ok := command.Feature()
	op := adminMFARecoveryIssueOriginalCaptureOperation()
	b := spec.Binding
	if !ok || spec.Operation != op || b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || b.ActorID == identity.ActorID(b.UserID) || b.RecordID != string(b.CommandID) || b.CorrelationID != string(b.CommandID) || len(spec.Fields) != 2 {
		return identity.FeatureCommandSpec{}, false
	}
	_, intentOK := adminMFARecoveryIssueOriginalDigest(spec.Fields, "admin.mfa.recovery.issue.intent.digest")
	_, captureOK := adminMFARecoveryIssueOriginalDigest(spec.Fields, "admin.mfa.recovery.issue.approval.capture.digest")
	_, session := command.SessionToken()
	_, preauth := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !intentOK || !captureOK || session || preauth || code || recovery {
		return identity.FeatureCommandSpec{}, false
	}
	return spec, true
}

// ObserveAdminMFARecoveryIssueApprovalCapture authenticates only this exact
// separately committed native capture command for an authorized historical
// retry. The native owner reconstructs original from its retained MFA row using
// the original epochs/cutoff and exact two fields. Current QueryPolicy authorizes
// disclosure using the actual caller/context; this method never manufactures a
// principal, substitutes reset approval, or returns private command fields.
//
// The existing kernel-owned primary reader supplies immutable claim/journal
// evidence. The retained original key authenticates every original command byte,
// closed plan and exact committed 0->1 receipt. Missing, retired, pending,
// unknown, aborted or mismatched history cannot become success or absence proof.
// This performs no transaction, reservation, reconciliation, participant effect
// or freshness renewal. An expired historical cutoff remains expired; actual
// issue consumption still requires native locked expiry/current-epoch checks.
func (c *Coordinator) ObserveAdminMFARecoveryIssueApprovalCapture(ctx context.Context, original identity.Command, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if ctx == nil || c == nil || c.registry == nil || c.commandRead == nil || c.queryPolicy == nil || !validCommandQueryPolicy(*c.queryPolicy) || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return identity.CommandResult{}, coordinatorError()
	}
	spec, ok := adminMFARecoveryIssueCaptureObservationSpec(original)
	if !ok {
		return identity.CommandResult{}, invalidPlan()
	}
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	entry, err := c.registry.selectFeatureOperation(FeatureRegistration{Contributor: native, Operation: spec.Operation})
	if err != nil {
		return identity.CommandResult{}, invalidPlan()
	}
	if _, ok := entry.contributor.(FeatureExecutionContributor); !ok {
		return identity.CommandResult{}, invalidPlan()
	}
	bounded, stop := context.WithTimeout(ctx, c.maximumDuration)
	defer stop()
	query := creationRecoveryQuery(spec.Binding)
	result, err := c.queryCommandReceiptChecked(bounded, query, caller, func(observed commandObservation) error {
		//glippy:ignore callee-drops-context -- The bounded read and policy carry context; this exact approval uses the pure feature codec, not the OAuth codecs.
		return checkAdminMFARecoveryIssueCaptureObservation(original, observed, c.keys.retained)
	})
	if err != nil {
		return identity.CommandResult{}, err
	}
	if result.Binding != spec.Binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}) || result.AuditEventID == "" {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	return result, nil
}

func checkAdminMFARecoveryIssueCaptureObservation(original identity.Command, observed commandObservation, retained map[uint32][32]byte) error {
	spec, valid := adminMFARecoveryIssueCaptureObservationSpec(original)
	if !valid || observed.tenant != string(spec.Binding.TenantID) || observed.purpose != spec.Binding.OperationID || observed.retired || observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" || observed.preparationProfile != nil || observed.declaration != nil || observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return identity.ForbiddenError{}
	}
	key, present := retained[uint32(observed.fingerprintKeyVersion)]
	if !present || key == ([32]byte{}) {
		return identity.UnavailableError{}
	}
	claim, err := prepareClaim(original, key)
	if err != nil {
		return identity.ForbiddenError{}
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	if !bytes.Equal(claim.safeFields, observed.scope) || !hmac.Equal(fingerprint[:], observed.fingerprint) {
		return identity.ForbiddenError{}
	}
	plan, err := decodeFeaturePlan(spec.Binding, fingerprint, observed.plan)
	if err != nil || !validAdminMFARecoveryIssueOriginalApprovalPlan(plan) {
		return identity.ForbiddenError{}
	}
	result, err := commandReceipt(creationRecoveryQuery(spec.Binding), observed, nil)
	if err != nil || result.Binding != spec.Binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}) || result.AuditEventID == "" {
		return identity.ForbiddenError{}
	}
	return nil
}
