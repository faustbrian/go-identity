package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const deletionRequestedEvent = "identity.deletion_requested.v1"

// DeletionConsumerManifestDigest binds the complete exact ordered deletion
// consumer snapshot, including unavailable owners. It is not acknowledgement.
func DeletionConsumerManifestDigest(contracts map[string]StatusConsumerContract) ([32]byte, error) {
	snapshot, err := freezeDeletionConsumers(contracts)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256([]byte(snapshot)), nil
}

func freezeDeletionConsumers(contracts map[string]StatusConsumerContract) (string, error) {
	ids := identity.DeletionConsumers()
	if len(ids) != len(contracts) {
		return "", invalidPlan()
	}
	consumers := make([]userAnonymizeConsumer, 0, len(ids))
	for _, id := range ids {
		c, ok := contracts[id]
		if !ok || c.Version == 0 || c.Fingerprint == ([32]byte{}) {
			return "", invalidPlan()
		}
		consumers = append(consumers, userAnonymizeConsumer{ID: id, Version: c.Version, Fingerprint: hex.EncodeToString(c.Fingerprint[:])})
	}
	wire, err := json.Marshal(consumers)
	if err != nil {
		return "", identity.UnavailableError{}
	}
	return string(wire), nil
}

const insertDeletionPendingSQL = `WITH blocked AS (
 UPDATE identity.users SET status='suspended',status_expires_at=NULL,privacy_disposition='deletion-pending',
 version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,
 identifier_version=identifier_version+1,credential_version=credential_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::text::numeric AND authority_version=$4::text::numeric
 AND privacy_epoch=$5::text::numeric AND legal_hold_version=$6::text::numeric AND status='active' AND privacy_disposition='idle'
 AND identifier_version<18446744073709551615 AND credential_version<18446744073709551615
 RETURNING tenant_id,user_id,version,authority_version,privacy_epoch
), admitted AS (
 INSERT INTO identity.deletion_cascades
 (tenant_id,user_id,cascade_id,generation,operation,command_key,request_key,manifest_version,manifest_fingerprint,
 user_version,authority_version,privacy_epoch,retention_policy_version,trigger_event_id,requested_at,state)
 SELECT tenant_id,user_id,$7,1,'identity.deletion.confirm',$8,$9,'identity-lifecycle-consumers-v1',$10,
 version,authority_version,privacy_epoch,$11::text::numeric,$12,$13,'pending' FROM blocked
 RETURNING tenant_id,cascade_id,generation
)
 INSERT INTO identity.deletion_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT a.tenant_id,a.cascade_id,a.generation,c.ordinality-1,c.entry->>'consumer_id',
 (c.entry->>'contract_version')::bigint,decode(c.entry->>'contract_fingerprint','hex')
 FROM admitted a CROSS JOIN jsonb_array_elements($14::text::jsonb) WITH ORDINALITY AS c(entry,ordinality)`

func admitDeletionPending(ctx context.Context, w Work, s identity.DeletionConfirmCommandSpec, snapshot string) (identity.DeletionReceipt, error) {
	var zero identity.DeletionReceipt
	r := s.Request
	if w.state.deletion == nil || !w.state.deletion.admitted || w.state.deletion.receipt != nil || w.state.binding != s.Binding || sha256.Sum256([]byte(snapshot)) != r.ConsumerManifestSHA256 {
		return zero, w.fail(ctx, invalidWork())
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return zero, w.fail(ctx, identity.UnavailableError{})
	}
	event, err := w.bindLifecycleCascade(ctx, id, 1)
	if err != nil {
		return zero, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.Binding.CommandID))
	request, _ := base64.RawURLEncoding.Strict().DecodeString(string(r.Binding.CommandID))
	n, err := w.Exec(ctx, insertDeletionPendingSQL, string(s.Binding.TenantID), string(s.Binding.UserID), strconv.FormatUint(r.ExpectedUserVersion, 10),
		strconv.FormatUint(r.ExpectedAuthorityVersion, 10), strconv.FormatUint(r.ExpectedPrivacyEpoch, 10), strconv.FormatUint(r.ExpectedLegalHoldVersion, 10),
		string(id), command, request, r.ConsumerManifestSHA256[:], strconv.FormatUint(r.RetentionPolicyVersion, 10), event, now, snapshot)
	if err != nil {
		return zero, err
	}
	if n != int64(len(identity.DeletionConsumers())) {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	receipt := identity.DeletionReceipt{RequestCommandID: r.Binding.CommandID, PreviousUserVersion: r.ExpectedUserVersion, UserVersion: r.ExpectedUserVersion + 1,
		PreviousAuthorityVersion: r.ExpectedAuthorityVersion, AuthorityVersion: r.ExpectedAuthorityVersion + 1, PreviousPrivacyEpoch: r.ExpectedPrivacyEpoch, PrivacyEpoch: r.ExpectedPrivacyEpoch + 1,
		CascadeID: id, Generation: 1, Status: identity.RevocationPending, ManifestVersion: identity.DeletionManifestVersion, ConsumerManifestSHA256: r.ConsumerManifestSHA256}
	w.state.deletion.receipt = &receipt
	if err := w.StageLifecycle(0, now); err != nil {
		return zero, err
	}
	return receipt, nil
}

func persistDeletionRequest(ctx context.Context, w Work, s identity.DeletionRequestCommandSpec, expires time.Time) (identity.DeletionRequestReceipt, error) {
	digest, err := identity.DeletionIntentDigest(s)
	if err != nil {
		return identity.DeletionRequestReceipt{}, w.fail(ctx, err)
	}
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.Binding.CommandID))
	n, err := w.Exec(ctx, `INSERT INTO identity.deletion_requests(tenant_id,user_id,operation,command_key,intent_digest,session_id,session_version,expires_at)
 VALUES($1,$2,'identity.deletion.request',$3,$4,$5,$6::text::numeric,$7)`, string(s.Binding.TenantID), string(s.Binding.UserID), command, digest[:], s.SessionID, strconv.FormatUint(s.SessionVersion, 10), expires)
	if err != nil {
		return identity.DeletionRequestReceipt{}, err
	}
	if n != 1 {
		return identity.DeletionRequestReceipt{}, w.fail(ctx, invalidWork())
	}
	receipt := identity.DeletionRequestReceipt{IntentDigest: digest, ExpiresAt: expires}
	w.state.deletion.request = &receipt
	return receipt, nil
}

func requireDeletionRequest(ctx context.Context, w Work, s identity.DeletionConfirmCommandSpec) error {
	r := s.Request
	digest, _ := identity.DeletionIntentDigest(r)
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(r.Binding.CommandID))
	rows, err := w.Query(ctx, `SELECT 1 FROM identity.deletion_requests r JOIN identity.commands j ON
 (j.tenant_id,j.purpose,j.command_id)=(r.tenant_id,r.operation,r.command_key)
 WHERE r.tenant_id=$1 AND r.user_id=$2 AND r.command_key=$3 AND r.intent_digest=$4
 AND r.session_id=$5 AND r.session_version=$6::text::numeric AND r.expires_at>clock_timestamp() AND j.state='committed' FOR UPDATE OF r`,
		string(r.Binding.TenantID), string(r.Binding.UserID), key, digest[:], r.SessionID, strconv.FormatUint(r.SessionVersion, 10))
	if err != nil {
		return err
	}
	var one int
	ok := rows.Next() && rows.Scan(&one) == nil && one == 1 && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !ok {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}
