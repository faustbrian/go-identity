package postgres

import (
	"context"
	"encoding/base64"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// OneTapOriginRetirementGrant reads the original committed Start's sole
// non-bearer callback grant from the coordinator's retained plan. Expiry does
// not prevent retirement and no deadline is renewed. Missing, pruned, foreign
// or incomplete history denies. The native owner must separately authenticate
// the disable source and original sealed provider/configuration epoch; this
// locator is neither source authority nor a usable credential.
func (w Work) OneTapOriginRetirementGrant(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (CapabilityPlan, error) {
	scope, err := w.OneTapOriginRetirementScope(ctx, owner, command)
	if err != nil {
		return CapabilityPlan{}, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.OriginCommandID))
	if err != nil {
		return CapabilityPlan{}, w.fail(ctx, invalidPlan())
	}
	rows, err := w.Query(ctx, oneTapOriginRetirementGrantSQL, id, string(scope.TenantID), oneTapStartPurpose)
	if err != nil {
		return CapabilityPlan{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return CapabilityPlan{}, err
		}
		return CapabilityPlan{}, w.fail(ctx, identity.ForbiddenError{})
	}
	var safe, fingerprint, plan []byte
	defer func() { clear(safe); clear(fingerprint); clear(plan) }()
	if err := rows.Scan(&safe, &fingerprint, &plan); err != nil {
		return CapabilityPlan{}, err
	}
	if rows.Next() {
		return CapabilityPlan{}, w.fail(ctx, identity.UnavailableError{})
	}
	if err := rows.Err(); err != nil {
		return CapabilityPlan{}, err
	}
	grant, err := decodeOneTapOriginRetirementGrant(scope, safe, fingerprint, plan)
	if err != nil {
		return CapabilityPlan{}, w.fail(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return CapabilityPlan{}, w.fail(ctx, err)
	}
	return grant, nil
}

// Both retained records are point-keyed by the original Start command. The
// final committed plan, not an earlier preparation or decrypted proof, owns
// the callback grant locator even after ciphertext has been erased.
const oneTapOriginRetirementGrantSQL = `SELECT c.safe_fields,c.fingerprint,j.command_plan
 FROM identity.identity_command_id_claims c JOIN identity.commands j
 ON j.command_id=c.command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose
 WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.purpose=$3 AND NOT c.retired
 AND j.state='committed' AND j.terminal_class='committed' AND j.command_plan IS NOT NULL`

func decodeOneTapOriginRetirementGrant(scope OneTapOriginRetirementScope, safeFields, fingerprint, wire []byte) (CapabilityPlan, error) {
	if len(fingerprint) != 32 || [32]byte(fingerprint) == ([32]byte{}) {
		return CapabilityPlan{}, identity.ForbiddenError{}
	}
	b, operation, err := decodeObservedScope(safeFields)
	if err != nil || operation == nil || b.TenantID != scope.TenantID || b.CommandID != scope.OriginCommandID ||
		b.RecordID != string(scope.FlowID) || b.CorrelationID != string(b.CommandID) {
		return CapabilityPlan{}, identity.ForbiddenError{}
	}
	switch scope.GrantPurpose {
	case oneTapCallbackPurpose:
		if *operation != OneTapStartOperation() || scope.OriginUserID != "" || b.ActorKind != authorization.SubjectServiceAccount || b.UserID != "" || b.AnonymousFlowID != string(scope.FlowID) {
			return CapabilityPlan{}, identity.ForbiddenError{}
		}
	case oneTapLinkCallbackPurpose:
		// The committed link start must be the named user's own.
		if *operation != OneTapLinkStartOperation() || scope.OriginUserID == "" || !validOneTapLinkStartBinding(b) || b.UserID != scope.OriginUserID {
			return CapabilityPlan{}, identity.ForbiddenError{}
		}
	default:
		return CapabilityPlan{}, identity.ForbiddenError{}
	}
	plan, err := decodeFeaturePlan(b, [32]byte(fingerprint), wire)
	if err != nil || !validOneTapStartPlan(b, plan) || plan.CapabilityIssuance == nil || len(plan.CapabilityIssuance.Grants) != 1 {
		return CapabilityPlan{}, identity.ForbiddenError{}
	}
	grant := plan.CapabilityIssuance.Grants[0]
	if string(grant.Purpose) != scope.GrantPurpose {
		return CapabilityPlan{}, identity.ForbiddenError{}
	}
	return grant, nil
}
