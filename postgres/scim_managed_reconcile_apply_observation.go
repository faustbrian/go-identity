package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// ObserveSCIMManagedReconcileApplyPreparation reads only an authenticated,
// committed original preparation. The original command must come from the
// native owner's retained original, never from current candidate selection.
// Current QueryPolicy authorizes disclosure before historical custody is
// returned. The returned receipt is the actual kernel journal receipt, the
// scalar plan is an owned frozen copy, and generation/fingerprint are retained
// native values. Nothing here proves child dispatch, withdrawal or Apply success.
//
// Missing, pending, retired, mismatched and unavailable history return zero
// custody with an error; they never prove absence, noncommit or permission to
// select another child. This bounded read changes no state, lease or authority
// and invokes no participant. Safe concurrent use follows Coordinator's contract.
func (c *Coordinator) ObserveSCIMManagedReconcileApplyPreparation(ctx context.Context, original identity.Command, caller authorization.DecisionContext) (identity.CommandResult, SCIMManagedReconcileApplyPlan, [32]byte, uint64, error) {
	var selected SCIMManagedReconcileApplyPlan
	var fingerprint [32]byte
	var generation uint64
	fail := func(err error) (identity.CommandResult, SCIMManagedReconcileApplyPlan, [32]byte, uint64, error) {
		return identity.CommandResult{}, SCIMManagedReconcileApplyPlan{}, [32]byte{}, 0, err
	}
	if ctx == nil || c == nil || c.registry == nil || c.commandRead == nil || c.queryPolicy == nil ||
		!validCommandQueryPolicy(*c.queryPolicy) || c.maximumDuration <= 0 || c.maximumDuration > time.Minute {
		return fail(coordinatorError())
	}
	spec, ok := original.Feature()
	registration := scimManagedReconcileApplyOperationRegistration(spec.Operation)
	if !ok || !scimManagedReconcileApplySelected(&registration) || !validSCIMManagedReconcileApplyBinding(spec.Binding) || spec.Binding.ValidateFor(spec.Operation) != nil {
		return fail(invalidPlan())
	}
	entry, err := c.registry.selectFeatureOperation(registration)
	if err != nil {
		return fail(invalidPlan())
	}
	if _, ok := entry.contributor.(FeatureCommitContributor); !ok {
		return fail(invalidPlan())
	}
	bounded, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	result, err := c.queryCommandReceiptChecked(bounded, creationRecoveryQuery(spec.Binding), caller, func(observed commandObservation) error {
		var checkErr error
		//glippy:ignore callee-drops-context -- The closed SCIM command uses the synchronous feature codec, never the OAuth callback codecs that create a context.
		selected, fingerprint, generation, checkErr = checkSCIMApplyCommittedObservation(original, observed, c.keys.retained)
		return checkErr
	})
	if err != nil {
		return fail(err)
	}
	version := selected.ConnectionVersion
	if generation == 0 || fingerprint == ([32]byte{}) || result.Binding != spec.Binding || result.Outcome != identity.CommitOutcomeCommitted ||
		result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: registration.Operation, BeforeVersion: version, AfterVersion: version}) || result.AuditEventID == "" {
		return fail(identity.ForbiddenError{})
	}
	return result, selected, fingerprint, generation, nil
}

func checkSCIMApplyCommittedObservation(original identity.Command, observed commandObservation, retained map[uint32][32]byte) (SCIMManagedReconcileApplyPlan, [32]byte, uint64, error) {
	fail := func(err error) (SCIMManagedReconcileApplyPlan, [32]byte, uint64, error) {
		return SCIMManagedReconcileApplyPlan{}, [32]byte{}, 0, err
	}
	spec, ok := original.Feature()
	if !ok || !scimManagedReconcileApplyOperationSelected(spec.Operation) || !validSCIMManagedReconcileApplyBinding(spec.Binding) || spec.Binding.ValidateFor(spec.Operation) != nil ||
		observed.tenant != string(spec.Binding.TenantID) || observed.purpose != spec.Binding.OperationID || observed.retired ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.scimApplyGeneration == nil || observed.preparationProfile != nil || observed.declaration != nil ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return fail(identity.ForbiddenError{})
	}
	generation, err := strconv.ParseUint(*observed.scimApplyGeneration, 10, 64)
	if err != nil || generation == 0 || strconv.FormatUint(generation, 10) != *observed.scimApplyGeneration {
		return fail(identity.UnavailableError{})
	}
	key, present := retained[uint32(observed.fingerprintKeyVersion)]
	if !present || key == ([32]byte{}) {
		return fail(identity.UnavailableError{})
	}
	claim, err := prepareClaim(original, key)
	if err != nil {
		return fail(identity.ForbiddenError{})
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	if !bytes.Equal(claim.safeFields, observed.scope) || !hmac.Equal(fingerprint[:], observed.fingerprint) {
		return fail(identity.ForbiddenError{})
	}
	plan, err := decodeFeaturePlan(spec.Binding, fingerprint, observed.plan)
	if err != nil || !validSCIMManagedReconcileApplyCommand(original, plan) {
		return fail(identity.ForbiddenError{})
	}
	result, err := commandReceipt(creationRecoveryQuery(spec.Binding), observed, nil)
	version := plan.SCIMReconcileApply.ConnectionVersion
	if err != nil || result.Binding != spec.Binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		*result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: version, AfterVersion: version}) || result.AuditEventID == "" {
		return fail(identity.ForbiddenError{})
	}
	return *plan.SCIMReconcileApply, fingerprint, generation, nil
}

// Read the actual committed execution generation without widening the shared
// historical projection. Matching every immutable observed byte makes a second
// read safe: snapshot loss is uncertainty, not a new generation or absence.
const observedSCIMApplyGenerationSQL = `SELECT j.generation::text
FROM identity.identity_command_id_claims c JOIN identity.commands j USING(command_id)
WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.purpose=$3 AND c.safe_fields=$4 AND c.fingerprint=$5
AND NOT c.retired AND c.fingerprint_key_version=$6
AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose AND j.state='committed' AND j.terminal_class='committed'
AND j.result_version=1 AND j.result=$7 AND j.command_plan=$8`

func readObservedSCIMApplyGeneration(ctx context.Context, reader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id []byte, observed *commandObservation) error {
	observed.scimApplyGeneration = nil
	_, feature, err := decodeObservedScope(observed.scope)
	if err != nil || feature == nil || !scimManagedReconcileApplyOperationSelected(*feature) || observed.retired ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.resultVersion == nil || *observed.resultVersion != 1 || len(observed.plan) == 0 || len(observed.result) == 0 {
		return nil
	}
	err = reader.QueryRow(ctx, observedSCIMApplyGenerationSQL, id, observed.tenant, observed.purpose, observed.scope,
		observed.fingerprint, observed.fingerprintKeyVersion, observed.result, observed.plan).Scan(&observed.scimApplyGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.UnavailableError{}
	}
	return err
}
