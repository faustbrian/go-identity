package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// Recover reads the exact original committed counter result from the primary
// without charging, registering keys, sampling a clock or renewing freshness.
// Keep the original opaque command and its policy/key configuration unchanged.
// A repeatable-read, read-only transaction authenticates stable scope custody,
// complete retained key history and the sealed result in one snapshot. Capacity
// exhaustion does not erase historical results. Missing, foreign or corrupt
// history fails closed with no result; absence never authorizes a resend or
// proves noncommit. A recovered result is historical, not current admission.
// Context cancellation and the configured timeout bound all database work.
func (s DurableCounterStore) Recover(ctx context.Context, command risk.CounterCommand) (risk.CounterResult, error) {
	if s.state == nil || ctx == nil {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	if err := ctx.Err(); err != nil {
		return risk.CounterResult{}, err
	}
	p := s.state
	if command.ValidateConfiguration(p.config.Policy, p.config.Keys) != nil {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	b := command.Bindings()
	if !p.tenants[b.Tenant] || b.Window%time.Microsecond != 0 {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	attempt, err := p.replay.Attempt(command)
	if err != nil {
		return risk.CounterResult{}, err
	}
	fingerprint, err := hex.DecodeString(b.Fingerprint)
	if err != nil || len(fingerprint) != 32 {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	bounded, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	tx, err := p.config.Pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	defer velocityRollbackContext(bounded, tx)
	var marker, originalFingerprint, payload, seal []byte
	var records int64
	err = tx.QueryRow(bounded, `SELECT s.key_marker,s.records,a.fingerprint,a.snapshots,a.seal FROM `+p.schema+`.durable_counter_scopes s JOIN `+p.schema+`.durable_counter_attempts a USING(namespace,tenant_id) WHERE s.namespace=$1 AND s.tenant_id=$2 AND a.attempt_digest=$3`, p.config.Namespace, b.Tenant, attempt[:]).Scan(&marker, &records, &originalFingerprint, &payload, &seal)
	expected := velocityMAC(p.config.ReplayKey, "identity-risk-durable-scope-v1", p.config.Namespace, b.Tenant)
	if err != nil || records < 1 || records > 1000000 || !hmac.Equal(marker, expected) {
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	known, _, err := p.retainedKeys(bounded, tx, b)
	if err != nil {
		return risk.CounterResult{}, err
	}
	var keys []risk.CounterKey
	for _, target := range b.Targets {
		if target.Dimension == risk.TenantDimension {
			keys = target.Keys
		}
	}
	if len(known) != len(keys) {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	for _, key := range keys {
		if known[key.Version] != key.Encoded {
			return risk.CounterResult{}, risk.ErrInvalidCounterCommand
		}
	}
	result, err := p.retainedResult(command, attempt[:], fingerprint, originalFingerprint, payload, seal)
	if err != nil {
		return risk.CounterResult{}, err
	}
	if err := tx.Commit(bounded); err != nil {
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	return result, nil
}

func (s *durableCounterState) retainedResult(command risk.CounterCommand, attempt, fingerprint, originalFingerprint, payload, seal []byte) (risk.CounterResult, error) {
	if !hmac.Equal(fingerprint, originalFingerprint) {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	b := command.Bindings()
	if len(payload) > 4096 || !hmac.Equal(seal, s.seal(b.Tenant, attempt, fingerprint, payload)) {
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	var snapshot []risk.Counter
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil || len(snapshot) != len(b.Targets) {
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	if err := decoder.Decode(new(any)); err != io.EOF || !velocitySnapshotsValid(b, snapshot) {
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	return risk.NewCounterResult(command, risk.CounterCommitted, snapshot)
}

func (s *durableCounterState) retainedKeys(ctx context.Context, tx pgx.Tx, b risk.CounterBinding) (map[uint32]string, uint32, error) {
	rows, err := tx.Query(ctx, `SELECT key_version,key_id FROM `+s.schema+`.durable_counter_keys WHERE namespace=$1 AND tenant_id=$2 AND operation=$3 AND phase=$4 ORDER BY key_version DESC LIMIT 5`, s.config.Namespace, b.Tenant, string(b.Operation), string(b.Phase))
	if err != nil {
		return nil, 0, identity.UnavailableError{}
	}
	defer rows.Close()
	known := make(map[uint32]string, 4)
	var maximum uint32
	for rows.Next() {
		var version uint32
		var id string
		if rows.Scan(&version, &id) != nil || len(known) == 4 {
			return nil, 0, identity.UnavailableError{}
		}
		known[version] = id
		if version > maximum {
			maximum = version
		}
	}
	if rows.Err() != nil {
		return nil, 0, identity.UnavailableError{}
	}
	return known, maximum, nil
}
