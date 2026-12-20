package postgres

import (
	"context"
	"crypto/subtle"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// AdminPasswordSetEffect revokes the complete target session set in the native
// password owner's Work. It cannot preserve a prefix, issue a session or change
// the administrator's session. A whole-set cap overflow rolls back all effects.
type AdminPasswordSetEffect struct {
	config  Config
	schema  string
	maximum uint32
}

// NewAdminPasswordSetEffect freezes a positive whole-set cap at most 100000 and
// a storage budget at most one minute without IO. Dependencies remain borrowed.
func NewAdminPasswordSetEffect(c Config, maximum uint32) (*AdminPasswordSetEffect, error) {
	if !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || maximum == 0 || maximum > 100000 {
		return nil, session.ErrInvalidSessionCommand
	}
	return &AdminPasswordSetEffect{config: c, schema: pgx.Identifier{c.Schema}.Sanitize(), maximum: maximum}, nil
}

// Apply stages complete revocation and pruning-safe, hash-free effect evidence
// through the exact native password owner's borrowed Work. Propagate every error
// so the coordinator rolls back all effects; a provisional receipt is no commit.
func (e *AdminPasswordSetEffect) Apply(ctx context.Context, w kernel.Work, owner kernel.AdminPasswordSetContributor, command identity.Command) (identity.FeatureReceipt, error) {
	if ctx == nil || e == nil || owner == nil {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	b, f, life, err := w.FeatureScope(owner)
	spec, ok := command.AdminPasswordSetFeature()
	if err != nil || !ok || spec.Binding != b || f.Operation != identity.AdminPasswordSetOperation() || spec.Operation != f.Operation ||
		f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		life.EventType != "password.changed.v1" || life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	i, err := owner.AdminPasswordSet(command)
	if err != nil || i.Credential.UserID != b.UserID || i.Credential.TenantID != b.TenantID || string(i.Credential.ID) != b.RecordID || i.Credential.Version != life.BeforeVersion {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	ctx, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	cursor, count := "", uint32(0)
	chain := resetSessionChain()
	for {
		rows, err := w.Query(ctx, `SELECT session_id,version::text FROM `+e.schema+`.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active' AND session_id>$3 ORDER BY session_id LIMIT 16 FOR UPDATE`, string(b.TenantID), string(b.UserID), cursor)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		type selected struct {
			id, version string
			value       uint64
		}
		page := make([]selected, 0, 16)
		for rows.Next() {
			var row selected
			if err = rows.Scan(&row.id, &row.version); err != nil {
				break
			}
			row.value, err = canonicalPasswordVersion(row.version)
			if err != nil || !scopeID(row.id) || row.id <= cursor || len(page) == 16 {
				err = ErrInvalidRecord
				break
			}
			cursor = row.id
			page = append(page, row)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if uint64(count)+uint64(len(page)) > uint64(e.maximum) {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
		for _, row := range page {
			n, err := w.Exec(ctx, `UPDATE `+e.schema+`.sessions SET state='revoked' WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND version=$4::numeric AND state='active'`, string(b.TenantID), string(b.UserID), row.id, row.version)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			if n != 1 {
				return identity.FeatureReceipt{}, identity.ConflictError{}
			}
			count++
			chain = resetSessionNext(chain, row.id, row.value)
		}
		if len(page) < 16 {
			break
		}
	}
	key, binding := revocationEvidence(b, life)
	result := resetSessionDigest(binding, i.ExpectedUserVersion, i.ExpectedAuthorityVersion, life.BeforeVersion, count, chain)
	n, err := w.Exec(ctx, `INSERT INTO `+e.schema+`.admin_password_sets(tenant_id,command_id,purpose,user_id,credential_id,before_user_version,before_authority_version,before_credential_version,revoked_count,effects_digest,binding_digest,result_digest) VALUES($1,$2,$3,$4,$5,$6::numeric,$7::numeric,$8::numeric,$9,$10,$11,$12)`, string(b.TenantID), key, b.OperationID, string(b.UserID), b.RecordID, strconv.FormatUint(i.ExpectedUserVersion, 10), strconv.FormatUint(i.ExpectedAuthorityVersion, 10), strconv.FormatUint(life.BeforeVersion, 10), int64(count), chain[:], binding[:], result[:])
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: f.Operation, BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, nil
}

// Recover compares retained original effect evidence without touching mutable
// sessions, reapplying revocation or supplying result-disclosure authorization.
func (e *AdminPasswordSetEffect) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.AdminPasswordSetContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || e == nil || owner == nil {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	ctx, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	b, f, l, err := w.FeatureScope(owner)
	if err != nil || f.Operation != identity.AdminPasswordSetOperation() || l.EventType != "password.changed.v1" {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	key, binding := revocationEvidence(b, l)
	rows, err := w.Query(ctx, `SELECT purpose,user_id,credential_id,before_user_version::text,before_authority_version::text,before_credential_version::text,revoked_count,effects_digest,binding_digest,result_digest FROM `+e.schema+`.admin_password_sets WHERE tenant_id=$1 AND command_id=$2`, string(b.TenantID), key)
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
	var purpose, user, credential, uv, av, cv string
	var count int64
	var effects, storedBinding, storedResult []byte
	if err := rows.Scan(&purpose, &user, &credential, &uv, &av, &cv, &count, &effects, &storedBinding, &storedResult); err != nil {
		return kernel.RecoveryUnknown, err
	}
	u, ue := canonicalPasswordVersion(uv)
	a, ae := canonicalPasswordVersion(av)
	c, ce := canonicalPasswordVersion(cv)
	if purpose != b.OperationID || user != string(b.UserID) || credential != b.RecordID || ue != nil || ae != nil || ce != nil || u == ^uint64(0) || a == ^uint64(0) || c != l.BeforeVersion || count < 0 || count > 100000 || len(effects) != 32 || subtle.ConstantTimeCompare(storedBinding, binding[:]) != 1 {
		return kernel.RecoveryUnknown, nil
	}
	var chain [32]byte
	copy(chain[:], effects)
	if chain == ([32]byte{}) || count == 0 && chain != resetSessionChain() {
		return kernel.RecoveryUnknown, nil
	}
	result := resetSessionDigest(binding, u, a, c, uint32(count), chain)
	if subtle.ConstantTimeCompare(storedResult, result[:]) != 1 {
		return kernel.RecoveryUnknown, nil
	}
	if rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, ErrInvalidRecord
	}
	return kernel.RecoveryCommitted, nil
}
