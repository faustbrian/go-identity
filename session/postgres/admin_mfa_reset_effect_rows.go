package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// stageAdminMFAResetSessions is unselected session-owner mechanics, not an
// administrative operation. No current caller may expose it: missing upstream
// requirements are exact same-Work independent-approval/MFA-participant proof,
// complete affected-set proof and durable disposition/commit/recovery agreement.
// It lends no transaction, pool, callback, continuing access or replacement
// material. Every error must abort the Work, including an error after a prefix.
func stageAdminMFAResetSessions(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, config Config, p adminMFAResetSessionPlan) error {
	if ctx == nil || !validSchema(config.Schema) || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return session.ErrInvalidSessionCommand
	}
	if err := p.validate(); err != nil {
		return err
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return err
	}
	_, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if binding != p.binding || fingerprint != p.fingerprint || generation != p.generation || lifecycle != p.lifecycle || registration.Operation != adminMFAResetSessionOperation() || registration.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return session.ErrInvalidSessionCommand
	}
	bounded, cancel := context.WithTimeout(ctx, config.MaximumDuration)
	defer cancel()
	schema := pgx.Identifier{config.Schema}.Sanitize()
	for start := 0; start < len(p.rows); start += adminMFAResetSessionBatchSize {
		batch := p.rows[start:min(start+adminMFAResetSessionBatchSize, len(p.rows))]
		args, err := adminMFAResetSessionBatchArguments(binding.TenantID, binding.UserID, batch)
		if err != nil {
			return err
		}
		// Inventory already holds sorted native row write fences. Batching
		// reduces round trips without widening that exact ID/version CAS set.
		n, err := w.Exec(bounded, adminMFAResetSessionBatchSQL(schema), args...)
		if err != nil {
			return err
		}
		if err := adminMFAResetSessionBatchResult(len(batch), n); err != nil {
			return err
		}
	}
	return bounded.Err()
}

// Bound each scalar JSON argument and statement's row work, while keeping the
// existing complete 1024-row operation limit. Empty operations execute no SQL.
const adminMFAResetSessionBatchSize = 32

func adminMFAResetSessionBatchSQL(schema string) string {
	return `UPDATE ` + schema + `.sessions s SET state='revoked'
FROM jsonb_to_recordset($3::jsonb) AS requested(session_id text,version text)
WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.session_id=requested.session_id COLLATE "C"
AND s.version=requested.version::numeric AND s.state='active'`
}

// Versions remain canonical decimal strings: no JSON number/float can round a
// uint64, and the owning predicate retains the native exact numeric equality.
// IDs and versions originate only from the locked canonical inventory, never
// an arbitrary DTO or caller-selected JSON document. Schema is already quoted.
func adminMFAResetSessionBatchArguments(tenant identity.TenantID, user identity.UserID, rows []adminMFAResetSessionRow) ([]any, error) {
	if !scopeID(string(tenant)) || !scopeID(string(user)) || len(rows) == 0 || len(rows) > adminMFAResetSessionBatchSize {
		return nil, session.ErrInvalidSessionCommand
	}
	type requestedSession struct {
		ID      string `json:"session_id"`
		Version string `json:"version"`
	}
	requested := make([]requestedSession, len(rows))
	previous := ""
	for i, row := range rows {
		if !scopeID(row.ID) || row.ID <= previous || row.Version == 0 {
			return nil, session.ErrInvalidSessionCommand
		}
		requested[i] = requestedSession{ID: row.ID, Version: strconv.FormatUint(row.Version, 10)}
		previous = row.ID
	}
	wire, err := json.Marshal(requested)
	if err != nil {
		return nil, err
	}
	return []any{string(tenant), string(user), string(wire)}, nil
}

// A mixed stale batch may have staged a matching subset. Any count mismatch
// must abort the original Work; neither that subset nor prior batches may commit.
func adminMFAResetSessionBatchResult(expected int, affected int64) error {
	if expected < 1 || expected > adminMFAResetSessionBatchSize || affected != int64(expected) {
		return identity.ConflictError{}
	}
	return nil
}
