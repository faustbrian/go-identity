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

const globalAuthorityManifest = "identity-lifecycle-consumers-v1"

// GlobalAuthorityAdvanceConsumers returns a fresh copy of the exact consumer
// manifest required for deployment authority invalidation. It describes pending
// cleanup contracts, not deployed consumers or successful acknowledgements.
func GlobalAuthorityAdvanceConsumers() []string {
	return []string{
		"identity/session", "identity/session/valkey", "identity/password", "identity/email",
		"identity/magiclink", "identity/otp", "identity/phone", "identity/anonymous",
		"identity/mfa", "webauthn", "passkey", "identity/oauth", "identity/oauth/onetap",
		"identity/oauth/proxy", "identity/apikey", "identity/apikey/valkey", "identity/impersonation",
		"organization", "sso", "scim", "oauth-server", "oauth-server/device", "oauth-server/oidc",
		"authorization", "authorization/valkey", "identity/risk", "identity/delivery", "audit",
	}
}

type globalAuthorityConsumer struct {
	ID          string `json:"consumer_id"`
	Version     uint32 `json:"contract_version"`
	Fingerprint string `json:"contract_fingerprint"`
}

func freezeGlobalAuthorityConsumers(contracts map[string]StatusConsumerContract) (string, error) {
	ids := GlobalAuthorityAdvanceConsumers()
	if len(contracts) != len(ids) {
		return "", coordinatorError()
	}
	consumers := make([]globalAuthorityConsumer, 0, len(ids))
	for _, id := range ids {
		contract, ok := contracts[id]
		if !ok || contract.Version == 0 || contract.Fingerprint == ([32]byte{}) {
			return "", coordinatorError()
		}
		consumers = append(consumers, globalAuthorityConsumer{id, contract.Version, hex.EncodeToString(contract.Fingerprint[:])})
	}
	snapshot, err := json.Marshal(consumers)
	if err != nil {
		return "", coordinatorError()
	}
	return string(snapshot), nil
}

const insertGlobalAuthorityCascadeSQL = `WITH admitted AS (
 INSERT INTO identity.global_authority_cascades
 (cascade_id,authority_id,before_version,after_version,generation,manifest_version,event_type,event_id,state,partition_id,operation,command_key,requested_at)
 VALUES ($1,$2,$3::text::numeric,$4::text::numeric,1,'identity-lifecycle-consumers-v1',$5,$6,'pending',$7,$8,$9,$10)
 RETURNING cascade_id
)
INSERT INTO identity.global_authority_consumers (cascade_id,consumer_id,contract_version,contract_fingerprint,state)
SELECT admitted.cascade_id, c.consumer_id, c.contract_version, decode(c.contract_fingerprint,'hex'), 'pending'
FROM admitted CROSS JOIN jsonb_to_recordset($11::text::jsonb) AS c(consumer_id text,contract_version bigint,contract_fingerprint text)`

func admitGlobalAuthorityCascade(ctx context.Context, w Work, spec identity.GlobalAuthorityAdvanceCommandSpec, now time.Time, snapshot string) (identity.GlobalAuthorityAdvanceReceipt, error) {
	if w.state.binding != spec.Binding || w.state.lifecycle == nil || w.state.globalAuthorityAdvance != nil || spec.ConsumerManifestSHA256 != sha256.Sum256([]byte(snapshot)) {
		return identity.GlobalAuthorityAdvanceReceipt{}, invalidWork()
	}
	plan := w.state.lifecycle.plan
	if plan != globalAuthorityLifecyclePlan(spec) {
		return identity.GlobalAuthorityAdvanceReceipt{}, invalidLifecycle()
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return identity.GlobalAuthorityAdvanceReceipt{}, identity.UnavailableError{}
	}
	eventID, err := w.bindLifecycleCascade(ctx, id, 1)
	if err != nil {
		return identity.GlobalAuthorityAdvanceReceipt{}, err
	}
	binding := spec.Binding
	key, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		return identity.GlobalAuthorityAdvanceReceipt{}, invalidWork()
	}
	count, err := w.Exec(ctx, insertGlobalAuthorityCascadeSQL, string(id), binding.RecordID,
		strconv.FormatUint(plan.BeforeVersion, 10), strconv.FormatUint(plan.AfterVersion, 10),
		plan.EventType, eventID, string(binding.TenantID), binding.OperationID, key, now, snapshot)
	if err != nil {
		return identity.GlobalAuthorityAdvanceReceipt{}, err
	}
	if count != int64(len(GlobalAuthorityAdvanceConsumers())) {
		return identity.GlobalAuthorityAdvanceReceipt{}, invalidLifecycle()
	}
	return identity.GlobalAuthorityAdvanceReceipt{BeforeVersion: plan.BeforeVersion, AfterVersion: plan.AfterVersion,
		CascadeID: id, Generation: 1, Status: identity.RevocationPending, ManifestVersion: globalAuthorityManifest}, nil
}

func globalAuthorityLifecyclePlan(spec identity.GlobalAuthorityAdvanceCommandSpec) LifecyclePlan {
	event := globalAuthorityLogoutEvent
	if spec.Reason == identity.GlobalAuthorityCompromise {
		event = globalAuthorityCompromiseEvent
	}
	return LifecyclePlan{EventType: event, BeforeVersion: spec.ExpectedVersion, AfterVersion: spec.ExpectedVersion + 1}
}
