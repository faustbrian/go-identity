package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const userAnonymizeRequestedEvent = "identity.anonymization_requested.v1"

func userAnonymizeLifecyclePlan(spec identity.UserAnonymizeCommandSpec) LifecyclePlan {
	return LifecyclePlan{EventType: userAnonymizeRequestedEvent,
		BeforeVersion: spec.ExpectedUserVersion, AfterVersion: spec.ExpectedUserVersion + 1}
}

// Account denial and cleanup admission are one provisional write. References
// to sessions, credentials, identifiers and external authority are not erased
// here: their cleanup is bound to the committed generation.
const insertUserAnonymizePendingSQL = `WITH blocked AS (
 UPDATE identity.users
 SET status=CASE WHEN status='active' THEN 'suspended' ELSE status END,
     status_expires_at=NULL, privacy_disposition='anonymization-pending',
     version=version+1, authority_version=authority_version+1, privacy_epoch=privacy_epoch+1,
     identifier_version=identifier_version+1, credential_version=credential_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND authority_version=$4::text::numeric
 AND privacy_epoch=$5::text::numeric AND legal_hold_version=$6::text::numeric AND privacy_disposition='idle'
 AND status IN ('active','suspended','banned')
 AND identifier_version<18446744073709551615 AND credential_version<18446744073709551615
 RETURNING tenant_id,user_id,version,authority_version,privacy_epoch,legal_hold,legal_hold_version
), admitted AS (
 INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
  before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
  legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
  requested_at,deadline,state)
 SELECT tenant_id,$8,1,user_id,$7,'identity.user.anonymize','identity-lifecycle-consumers-v1',$9,
        $3::text::numeric,version,$4::text::numeric,authority_version,$5::text::numeric,privacy_epoch,
        legal_hold,legal_hold_version,$10::text::numeric,$11,'identity.anonymization_requested.v1',1,$12,$13,'pending'
 FROM blocked RETURNING tenant_id,cascade_id,generation
), persisted AS (
 INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT a.tenant_id,a.cascade_id,a.generation,c.ordinality-1,c.entry->>'consumer_id',
        (c.entry->>'contract_version')::bigint,decode(c.entry->>'contract_fingerprint','hex')
 FROM admitted a CROSS JOIN jsonb_array_elements($14::text::jsonb) WITH ORDINALITY AS c(entry,ordinality)
 RETURNING 1
)
SELECT blocked.legal_hold, (SELECT count(*) FROM persisted) FROM blocked`

// admitUserAnonymizePending is private to the typed anonymization owner. The
// owner must lock and recheck both subjects, consume the original proof and
// advance the external authority dimensions in this same Work before calling.
// Snapshot is the canonical configuration frozen by that owner. This function
// cannot commit Work or undo a failed write; no public execution path can call
// it until the proof/authority owner has been integrated.
func admitUserAnonymizePending(ctx context.Context, w Work, snapshot string, window time.Duration) (identity.UserAnonymizeReceipt, error) {
	var receipt identity.UserAnonymizeReceipt
	if err := w.usable(); err != nil {
		return receipt, err
	}
	if ctx == nil || w.state.execution == nil || w.state.execution.reservation == nil || w.state.generation == 0 || w.state.feature != nil ||
		w.state.lifecycle == nil || w.state.userAnonymize != nil || window <= 0 || window%time.Microsecond != 0 {
		return receipt, w.fail(w.state.ctx, invalidWork())
	}
	original := w.state.execution.reservation.request.source
	if original == nil {
		return receipt, w.fail(ctx, invalidWork())
	}
	spec, ok := original.UserAnonymize()
	if !ok || spec.Binding != w.state.binding || identity.UserID(spec.Binding.ActorID) == spec.Binding.UserID ||
		w.state.lifecycle.plan != userAnonymizeLifecyclePlan(spec) || sha256.Sum256([]byte(snapshot)) != spec.ConsumerManifestSHA256 {
		return receipt, w.fail(ctx, invalidWork())
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return receipt, err
	}
	deadline := now.Add(window)
	if !postgresExactTime(deadline) {
		return receipt, w.fail(ctx, invalidWork())
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(spec.Binding.CommandID))
	if err != nil {
		return receipt, w.fail(ctx, invalidWork())
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return receipt, w.fail(ctx, identity.UnavailableError{})
	}
	eventID, err := w.bindLifecycleCascade(ctx, id, 1)
	if err != nil {
		return receipt, err
	}
	rows, err := w.Query(ctx, insertUserAnonymizePendingSQL, userAnonymizePendingParameters(spec, key, id, eventID, now, deadline, snapshot)...)
	if err != nil {
		return receipt, err
	}
	if !rows.Next() {
		err := rows.Err()
		rows.Close()
		if err != nil {
			return receipt, w.fail(ctx, err)
		}
		return receipt, w.fail(ctx, identity.ForbiddenError{})
	}
	var held bool
	var count int64
	err = rows.Scan(&held, &count)
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if err != nil || extra || rowErr != nil || count != int64(len(identity.UserAnonymizeConsumers())) {
		return receipt, w.fail(ctx, invalidLifecycle())
	}
	receipt = identity.UserAnonymizeReceipt{
		PreviousUserVersion: spec.ExpectedUserVersion, UserVersion: spec.ExpectedUserVersion + 1,
		PreviousAuthorityVersion: spec.ExpectedAuthorityVersion, AuthorityVersion: spec.ExpectedAuthorityVersion + 1,
		PreviousPrivacyEpoch: spec.ExpectedPrivacyEpoch, PrivacyEpoch: spec.ExpectedPrivacyEpoch + 1,
		LegalHold: held, LegalHoldVersion: spec.ExpectedLegalHoldVersion, RetentionPolicyVersion: spec.RetentionPolicyVersion,
		ConsumerManifestSHA256: spec.ConsumerManifestSHA256, CascadeID: id, Generation: 1,
		Status: identity.RevocationPending, ManifestVersion: identity.UserAnonymizeManifestVersion,
	}
	w.state.userAnonymize = &receipt
	if err := w.StageLifecycle(0, now); err != nil {
		return identity.UserAnonymizeReceipt{}, err
	}
	return receipt, nil
}

func userAnonymizePendingParameters(spec identity.UserAnonymizeCommandSpec, key []byte, id identity.CascadeID, eventID string, now, deadline time.Time, snapshot string) []any {
	return []any{string(spec.Binding.TenantID), string(spec.Binding.UserID),
		strconv.FormatUint(spec.ExpectedUserVersion, 10), strconv.FormatUint(spec.ExpectedAuthorityVersion, 10),
		strconv.FormatUint(spec.ExpectedPrivacyEpoch, 10), strconv.FormatUint(spec.ExpectedLegalHoldVersion, 10),
		key, string(id), spec.ConsumerManifestSHA256[:], strconv.FormatUint(spec.RetentionPolicyVersion, 10), eventID, now, deadline, snapshot}
}
