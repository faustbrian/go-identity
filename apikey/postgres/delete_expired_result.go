package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type expiryEffect struct {
	Schema     uint16
	Deleted    uint32
	NextCursor string
}

func (p *expiryPhase) persistResult(ctx context.Context, w kernel.Work, deleted uint32, next string) error {
	b, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || b != p.binding || fingerprint == ([32]byte{}) || generation == 0 || deleted > uint32(p.request.Limit) || len(next) > 512 {
		return apikey.ErrInvalid
	}
	bound, err := json.Marshal(storedBinding(b))
	if err != nil {
		return apikey.ErrInvalid
	}
	wire, err := json.Marshal(expiryEffect{Schema: 1, Deleted: deleted, NextCursor: next})
	if err != nil {
		return apikey.ErrInvalid
	}
	n, err := w.Exec(ctx, `INSERT INTO identity_api_keys.command_effects(command_id,tenant_id,key_id,binding,fingerprint,generation,record) VALUES($1,$2,$3,$4,$5,$6::numeric,$7)`, string(b.CommandID), string(b.TenantID), b.RecordID, bound, fingerprint[:], strconv.FormatUint(generation, 10), wire)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

func decodeExpiryEffect(binding identity.CommandBinding, bound, wire []byte) (expiryEffect, error) {
	if len(bound) > 4096 || len(wire) > 2048 || binding.ValidateFor(deleteExpiredOperation()) != nil || binding.RecordID != string(binding.CommandID) {
		return expiryEffect{}, identity.UnavailableError{}
	}
	want, err := json.Marshal(storedBinding(binding))
	var effect expiryEffect
	if err != nil || !bytes.Equal(want, bound) || decodeCanonical(wire, &effect) != nil || effect.Schema != 1 || effect.Deleted > 500 || len(effect.NextCursor) > 512 {
		return expiryEffect{}, identity.UnavailableError{}
	}
	return effect, nil
}

func (p *expiryPhase) result(ctx context.Context, receipt identity.CommandResult, executionErr error) (apikey.DeleteExpiredResult, error) {
	out := apikey.DeleteExpiredResult{Receipt: receipt}
	if receipt.Validate() != nil {
		if executionErr == nil {
			executionErr = identity.UnavailableError{}
		}
		return out, nativeError(ctx, executionErr)
	}
	if receipt.Binding != p.binding {
		return out, identity.UnavailableError{}
	}
	if receipt.Outcome == identity.CommitOutcomeUnknown {
		return out, identity.UnknownCommitError{CommandID: receipt.Binding.CommandID}
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, nativeError(ctx, executionErr)
	}
	if receipt.Feature == nil || receipt.Feature.Operation != deleteExpiredOperation() || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 1 {
		return out, identity.UnavailableError{}
	}
	var bound, wire []byte
	err := p.service.pool.Raw().QueryRow(ctx, `SELECT binding,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2 AND key_id=$3`, string(receipt.Binding.CommandID), string(receipt.Binding.TenantID), receipt.Binding.RecordID).Scan(&bound, &wire)
	if err != nil {
		return out, evidenceError(ctx, err)
	}
	effect, err := decodeExpiryEffect(receipt.Binding, bound, wire)
	if err != nil {
		return out, err
	}
	if p.cookie != nil {
		if err := p.requireCookieWindow(ctx); err != nil {
			return out, err
		}
	}
	out.Deleted, out.NextCursor = effect.Deleted, effect.NextCursor
	return out, nativeError(ctx, executionErr)
}

func (p *expiryPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: deleteExpiredOperation()}) || life != (kernel.LifecyclePlan{EventType: "api_key.expired_deleted.v1", AfterVersion: 1}) {
		return kernel.RecoveryUnknown, apikey.ErrInvalid
	}
	rows, err := w.Query(ctx, `SELECT binding,record FROM identity_api_keys.command_effects WHERE command_id=$1 AND tenant_id=$2 AND key_id=$3`, string(b.CommandID), string(b.TenantID), b.RecordID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var bound, wire []byte
	if err := rows.Scan(&bound, &wire); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if _, err := decodeExpiryEffect(b, bound, wire); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}
