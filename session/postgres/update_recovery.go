package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func updateIntentDigest(command identity.Command) ([32]byte, error) {
	if _, _, _, err := nativeUpdateIntent(command); err != nil {
		return [32]byte{}, err
	}
	p, _ := command.Feature()
	data, err := json.Marshal(p)
	if err != nil || len(data) > 65536 {
		return [32]byte{}, session.ErrInvalidSessionCommand
	}
	return sha256.Sum256(append([]byte("identity-session-update-intent-v1\x00"), data...)), nil
}

type retainedUpdate struct {
	source, successor         session.Session
	intent, label             [32]byte
	sourceHash, successorHash [32]byte
	family                    string
	disposed                  bool
}

type retainedUpdateRow struct {
	purpose, user, id, family, before, after   string
	binding, sourceHash, successorHash, intent []byte
	label, sourceBytes, successorBytes         []byte
}

func (r *Repository) updateSelect() string {
	return `SELECT purpose,user_id,session_id,family_id,before_version::text,after_version::text,binding_digest,source_digest,successor_digest,intent_digest,label_digest,source_record::text,successor_record::text FROM ` + r.schema + `.session_updates WHERE tenant_id=$1 AND command_id=$2`
}

func readUpdateRow(row rotationScanner) (retainedUpdateRow, error) {
	var n retainedUpdateRow
	err := row.Scan(&n.purpose, &n.user, &n.id, &n.family, &n.before, &n.after, &n.binding, &n.sourceHash, &n.successorHash, &n.intent, &n.label, &n.sourceBytes, &n.successorBytes)
	return n, err
}

func scanUpdate(row rotationScanner, b identity.CommandBinding, l kernel.LifecyclePlan) (retainedUpdate, error) {
	n, err := readUpdateRow(row)
	if err != nil {
		return retainedUpdate{}, err
	}
	return n.intactEvidence(b, l)
}

func (n retainedUpdateRow) intactEvidence(b identity.CommandBinding, l kernel.LifecyclePlan) (retainedUpdate, error) {
	var out retainedUpdate
	source, err := decodeRecord(n.sourceBytes)
	if err != nil {
		return out, err
	}
	successor, err := decodeRecord(n.successorBytes)
	if err != nil {
		return out, err
	}
	// A digest is sufficient for historical label intent; label plaintext is
	// not duplicated in terminal evidence or needed for outcome-only recovery.
	var native session.SessionCommand
	if state := successor.CSRFState(); state == (session.CSRFState{}) {
		native, err = session.NewUpdateCommand(b, source, "")
	} else {
		native, err = session.NewUpdateCommandWithCSRF(b, source, "", state)
	}
	if err != nil {
		return out, err
	}
	u, _ := native.Update()
	expectedNext, _, _ := encodeRecord(u.Successor)
	canonicalSource, _, _ := encodeRecord(source)
	canonicalNext, _, _ := encodeRecord(successor)
	old, _ := source.Bindings()
	next, _ := successor.Bindings()
	_, expected := updateEvidence(b, l)
	sourceHash, nextHash := sha256.Sum256(canonicalSource), sha256.Sum256(canonicalNext)
	if n.purpose != b.OperationID || n.user != string(b.UserID) || n.id != b.RecordID || n.family != old.FamilyID || n.before != strconv.FormatUint(l.BeforeVersion, 10) || n.after != strconv.FormatUint(l.AfterVersion, 10) || old.Version != l.BeforeVersion || next.Version != l.AfterVersion || !bytes.Equal(canonicalNext, expectedNext) || subtle.ConstantTimeCompare(n.binding, expected[:]) != 1 || subtle.ConstantTimeCompare(n.sourceHash, sourceHash[:]) != 1 || subtle.ConstantTimeCompare(n.successorHash, nextHash[:]) != 1 || !nonzeroUpdateDigest(n.intent) || !nonzeroUpdateDigest(n.label) {
		return out, session.ErrUnavailable
	}
	out.source, out.successor = source, successor
	copy(out.intent[:], n.intent)
	copy(out.label[:], n.label)
	return out, nil
}

func (n retainedUpdateRow) disposedEvidence(b identity.CommandBinding, l kernel.LifecyclePlan) (retainedUpdate, error) {
	_, expected := updateEvidence(b, l)
	if n.sourceBytes != nil || n.successorBytes != nil || l.BeforeVersion == 0 || l.BeforeVersion == ^uint64(0) || l.AfterVersion != l.BeforeVersion+1 ||
		n.purpose != b.OperationID || n.user != string(b.UserID) || n.id != b.RecordID || !scopeID(n.family) ||
		n.before != strconv.FormatUint(l.BeforeVersion, 10) || n.after != strconv.FormatUint(l.AfterVersion, 10) || subtle.ConstantTimeCompare(n.binding, expected[:]) != 1 ||
		!nonzeroUpdateDigest(n.sourceHash) || !nonzeroUpdateDigest(n.successorHash) || !nonzeroUpdateDigest(n.intent) || !nonzeroUpdateDigest(n.label) {
		return retainedUpdate{}, session.ErrUnavailable
	}
	return retainedUpdate{disposed: true, family: n.family, sourceHash: [32]byte(n.sourceHash), successorHash: [32]byte(n.successorHash), intent: [32]byte(n.intent), label: [32]byte(n.label)}, nil
}

func nonzeroUpdateDigest(digest []byte) bool {
	return len(digest) == 32 && [32]byte(digest) != ([32]byte{})
}

func (r *Repository) readUpdate(ctx context.Context, b identity.CommandBinding, l kernel.LifecyclePlan) (retainedUpdate, error) {
	id, _ := updateEvidence(b, l)
	rows, err := r.pool.Raw().Query(ctx, r.updateSelect(), string(b.TenantID), id)
	if err != nil {
		return retainedUpdate{}, readError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return retainedUpdate{}, readError(ctx, rows.Err())
		}
		return retainedUpdate{}, session.ErrUnavailable
	}
	n, err := readUpdateRow(rows)
	if err != nil {
		return retainedUpdate{}, readError(ctx, err)
	}
	if rows.Next() || rows.Err() != nil {
		return retainedUpdate{}, session.ErrUnavailable
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return retainedUpdate{}, readError(ctx, cause)
	}
	rows.Close()
	if n.sourceBytes != nil || n.successorBytes != nil {
		out, err := n.intactEvidence(b, l)
		if err != nil {
			return retainedUpdate{}, readError(ctx, err)
		}
		return out, nil
	}
	out, err := n.disposedEvidence(b, l)
	if err != nil {
		return retainedUpdate{}, err
	}
	// Old schemas cannot contain SQL NULL snapshots. Query the forward-only
	// marker only on the disposed branch, keeping active readers compatible
	// with the original history. Missing or partial evidence never grants use.
	if err := r.requireUpdateDisposal(ctx, b, id); err != nil {
		return retainedUpdate{}, err
	}
	return out, nil
}

func (r *Repository) requireUpdateDisposal(ctx context.Context, b identity.CommandBinding, id []byte) error {
	var cascade, generation string
	err := r.pool.Raw().QueryRow(ctx, r.disposedUpdateMarkerSQL(), string(b.TenantID), id, string(b.UserID)).Scan(&cascade, &generation)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return session.ErrUnavailable
	}
	if err != nil || ctx.Err() != nil {
		return readError(ctx, err)
	}
	_, cascadeErr := identity.ParseCascadeID(cascade)
	g, generationErr := strconv.ParseUint(generation, 10, 64)
	if cascadeErr != nil || generationErr != nil || g == 0 {
		return session.ErrUnavailable
	}
	return nil
}

func (r *Repository) disposedUpdateMarkerSQL() string {
	// Keep command order visible to the planner ahead of joins. A plain
	// equality lets it pick a tenant-prefix scan on the session-key index.
	return `WITH selected AS MATERIALIZED (
 SELECT tenant_id,user_id,disposal_cascade_id,disposal_generation FROM ` + r.schema + `.session_updates
 WHERE tenant_id=$1 AND command_id BETWEEN $2 AND $2 AND user_id=$3 AND source_record IS NULL AND successor_record IS NULL
 ORDER BY command_id LIMIT 1
 ) SELECT u.disposal_cascade_id,u.disposal_generation::text FROM selected u
 JOIN identity.user_anonymize_cascades c
   ON c.tenant_id=u.tenant_id AND c.user_id=u.user_id AND c.cascade_id=u.disposal_cascade_id AND c.generation=u.disposal_generation
 JOIN identity.user_anonymize_consumers m
   ON m.tenant_id=c.tenant_id AND m.cascade_id=c.cascade_id AND m.generation=c.generation
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE m.consumer_id='identity/session' AND j.state='committed'`
}

func (r *Repository) recoverUpdate(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, l, err := w.FeatureScope(r)
	if err != nil || f.Operation != session.UpdateOperation() || l.BeforeVersion == 0 || l.BeforeVersion == ^uint64(0) || l.AfterVersion != l.BeforeVersion+1 {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	id, _ := updateEvidence(b, l)
	rows, err := w.Query(ctx, r.updateSelect(), string(b.TenantID), id)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		return kernel.RecoveryNotCommitted, nil
	}
	if _, err = scanUpdate(rows, b, l); err != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, session.ErrUnavailable
	}
	return kernel.RecoveryCommitted, nil
}
