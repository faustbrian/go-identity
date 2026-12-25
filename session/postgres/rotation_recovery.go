package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// This bounded portable native intent binds every mapped field (including the
// original deadline/transport). It complements, never replaces, the kernel's
// keyed command fingerprint and sole authoritative receipt.
func rotationIntentDigest(command identity.Command) ([32]byte, error) {
	if _, _, _, err := nativeRotationIntent(command); err != nil {
		return [32]byte{}, err
	}
	spec, _ := command.Feature()
	data, err := json.Marshal(spec)
	if err != nil || len(data) > 65536 {
		return [32]byte{}, session.ErrInvalidSessionCommand
	}
	return sha256.Sum256(append([]byte("identity-session-rotation-intent-v1\x00"), data...)), nil
}

type retainedRotation struct {
	source, successor         session.Session
	intent                    [32]byte
	sourceHash, successorHash [32]byte
	family                    string
	familyVersion             uint64
	lookup                    session.TokenDigest
	expires                   time.Time
	disposed                  bool
}
type rotationScanner interface{ Scan(...any) error }

type retainedRotationRow struct {
	purpose, user, id, family, before, after             string
	retiredUser, retiredID, retiredFamily, retiredBefore string
	expiry                                               string
	binding, sourceHash, successorHash, intent           []byte
	sourceBytes, successorBytes, digest                  []byte
	version                                              int64
	retired                                              bool
}

func (r *Repository) rotationSelect() string {
	return `SELECT x.purpose,x.user_id,x.session_id,x.family_id,x.before_version::text,x.after_version::text,x.binding_digest,x.source_digest,x.successor_digest,x.intent_digest,x.source_record::text,x.successor_record::text,t.digest_version,t.digest,t.user_id,t.session_id,t.family_id,t.before_version::text,t.expires_at::text,c.retired FROM ` + r.schema + `.session_rotations x LEFT JOIN ` + r.schema + `.retired_tokens t ON t.tenant_id=x.tenant_id AND t.command_id=x.command_id LEFT JOIN ` + r.schema + `.token_claims c ON c.tenant_id=t.tenant_id AND c.digest_version=t.digest_version AND c.digest=t.digest AND c.session_id=t.session_id WHERE x.tenant_id=$1 AND x.command_id=$2`
}

func scanRotation(row rotationScanner, b identity.CommandBinding, l kernel.LifecyclePlan) (retainedRotation, error) {
	n, err := readRotationRow(row)
	if err != nil {
		return retainedRotation{}, err
	}
	return n.intactEvidence(b, l)
}

func readRotationRow(row rotationScanner) (retainedRotationRow, error) {
	var n retainedRotationRow
	err := row.Scan(&n.purpose, &n.user, &n.id, &n.family, &n.before, &n.after, &n.binding, &n.sourceHash, &n.successorHash, &n.intent, &n.sourceBytes, &n.successorBytes, &n.version, &n.digest, &n.retiredUser, &n.retiredID, &n.retiredFamily, &n.retiredBefore, &n.expiry, &n.retired)
	return n, err
}

func (n retainedRotationRow) intactEvidence(b identity.CommandBinding, l kernel.LifecyclePlan) (retainedRotation, error) {
	var out retainedRotation
	source, err := decodeRecord(n.sourceBytes)
	if err != nil {
		return out, err
	}
	successor, err := decodeRecord(n.successorBytes)
	if err != nil {
		return out, err
	}
	native, err := session.NewRotateCommand(b, source, successor)
	if err != nil {
		return out, err
	}
	rotation, _ := native.Rotation()
	old, _ := rotation.Source.Bindings()
	next, _ := rotation.Successor.Bindings()
	_, expected := rotationEvidence(b, l)
	canonicalSource, _, _ := encodeRecord(source)
	canonicalNext, _, _ := encodeRecord(successor)
	sh, nh := sha256.Sum256(canonicalSource), sha256.Sum256(canonicalNext)
	life, err := source.Lifetime(old.LastActivityAt)
	if err != nil {
		return out, err
	}
	if n.purpose != b.OperationID || n.user != string(b.UserID) || n.id != b.RecordID || n.family != old.FamilyID || n.before != strconv.FormatUint(l.BeforeVersion, 10) || n.after != strconv.FormatUint(l.AfterVersion, 10) || old.Version != l.BeforeVersion || next.Version != l.AfterVersion || subtle.ConstantTimeCompare(n.binding, expected[:]) != 1 || subtle.ConstantTimeCompare(n.sourceHash, sh[:]) != 1 || subtle.ConstantTimeCompare(n.successorHash, nh[:]) != 1 || !nonzeroUpdateDigest(n.intent) || n.version != int64(old.Lookup.KeyVersion) || !bytes.Equal(n.digest, old.Lookup.Sum[:]) || n.retiredUser != n.user || n.retiredID != n.id || n.retiredFamily != n.family || n.retiredBefore != n.before || n.expiry != life.AbsoluteExpiresAt.UTC().Format(storedTimeLayout) || !n.retired {
		return out, session.ErrUnavailable
	}
	copy(out.intent[:], n.intent)
	out.source = source
	out.successor = successor
	return out, nil
}

func (n retainedRotationRow) disposedEvidence(b identity.CommandBinding, l kernel.LifecyclePlan) (retainedRotation, error) {
	_, expected := rotationEvidence(b, l)
	expires, expiryErr := time.Parse(storedTimeLayout, n.expiry)
	if n.sourceBytes != nil || n.successorBytes != nil || b.ValidateFor(session.RotateOperation()) != nil ||
		b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) ||
		l.BeforeVersion == 0 || l.BeforeVersion == ^uint64(0) || l.AfterVersion != l.BeforeVersion+1 ||
		n.purpose != b.OperationID || n.user != string(b.UserID) || n.id != b.RecordID || !scopeID(n.family) ||
		n.before != strconv.FormatUint(l.BeforeVersion, 10) || n.after != strconv.FormatUint(l.AfterVersion, 10) ||
		subtle.ConstantTimeCompare(n.binding, expected[:]) != 1 || !nonzeroUpdateDigest(n.sourceHash) || !nonzeroUpdateDigest(n.successorHash) || !nonzeroUpdateDigest(n.intent) ||
		n.version <= 0 || n.version > int64(^uint32(0)) || !nonzeroUpdateDigest(n.digest) || !n.retired ||
		n.retiredUser != n.user || n.retiredID != n.id || n.retiredFamily != n.family || n.retiredBefore != n.before ||
		expiryErr != nil || !sessionReadTime(expires) || expires.UTC().Format(storedTimeLayout) != n.expiry {
		return retainedRotation{}, session.ErrUnavailable
	}
	return retainedRotation{disposed: true, family: n.family, lookup: session.TokenDigest{KeyVersion: uint32(n.version), Sum: [32]byte(n.digest)},
		expires: expires, sourceHash: [32]byte(n.sourceHash), successorHash: [32]byte(n.successorHash), intent: [32]byte(n.intent)}, nil
}

// Scalar custody is only historical integrity. Compare it again with the exact
// original request; the marker's source authority is not the session version or
// a newer family version, and retained hashes cannot manufacture session data.
func (n retainedRotation) matchesDisposedOriginal(rotation session.RotationCommandSpec, intent [32]byte) bool {
	before, beforeErr := rotation.Source.Bindings()
	vector, authorityErr := before.Authority.Bindings()
	life, lifeErr := rotation.Source.Lifetime(before.LastActivityAt)
	source, _, sourceErr := encodeRecord(rotation.Source)
	successor, _, successorErr := encodeRecord(rotation.Successor)
	return n.disposed && beforeErr == nil && authorityErr == nil && lifeErr == nil && sourceErr == nil && successorErr == nil &&
		n.intent == intent && n.family == before.FamilyID && n.familyVersion != 0 && n.familyVersion != ^uint64(0) &&
		n.familyVersion == vector.SessionFamily.Version && n.lookup == before.Lookup && n.expires.Equal(life.AbsoluteExpiresAt) &&
		n.sourceHash == sha256.Sum256(source) && n.successorHash == sha256.Sum256(successor)
}

func (r *Repository) readRotation(ctx context.Context, b identity.CommandBinding, l kernel.LifecyclePlan) (retainedRotation, error) {
	id, _ := rotationEvidence(b, l)
	rows, err := r.pool.Raw().Query(ctx, r.rotationSelect(), string(b.TenantID), id)
	if err != nil {
		return retainedRotation{}, readError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return retainedRotation{}, readError(ctx, rows.Err())
		}
		return retainedRotation{}, session.ErrUnavailable
	}
	n, err := readRotationRow(rows)
	if err != nil {
		return retainedRotation{}, readError(ctx, err)
	}
	if rows.Next() || rows.Err() != nil {
		return retainedRotation{}, session.ErrUnavailable
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return retainedRotation{}, readError(ctx, cause)
	}
	rows.Close()
	if n.sourceBytes != nil || n.successorBytes != nil {
		out, err := n.intactEvidence(b, l)
		if err != nil {
			return retainedRotation{}, readError(ctx, err)
		}
		return out, nil
	}
	out, err := n.disposedEvidence(b, l)
	if err != nil {
		return retainedRotation{}, err
	}
	// Original schemas never contain SQL NULL pairs. Keep their intact reader
	// independent of forward-only columns, and reuse the replay owner's exact
	// committed anonymization/consumer marker before accepting a disposed pair.
	markers, err := r.pool.Raw().Query(ctx, r.disposedRotationMarkerSQL(), string(b.TenantID), id, string(b.UserID))
	if err != nil {
		return retainedRotation{}, readError(ctx, err)
	}
	defer markers.Close()
	if !markers.Next() {
		return retainedRotation{}, readError(ctx, session.ErrUnavailable)
	}
	out.familyVersion, err = scanDisposedRotationMarker(markers)
	if err != nil || markers.Next() || markers.Err() != nil {
		return retainedRotation{}, readError(ctx, session.ErrUnavailable)
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return retainedRotation{}, readError(ctx, cause)
	}
	return out, nil
}

func (r *Repository) recoverRotation(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, l, err := w.FeatureScope(r)
	if err != nil || feature.Operation != session.RotateOperation() || l.BeforeVersion == 0 || l.BeforeVersion == ^uint64(0) || l.AfterVersion != l.BeforeVersion+1 {
		return kernel.RecoveryUnknown, session.ErrInvalidSessionCommand
	}
	id, _ := rotationEvidence(b, l)
	rows, err := w.Query(ctx, r.rotationSelect(), string(b.TenantID), id)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryNotCommitted, nil
	}
	_, err = scanRotation(rows, b, l)
	if err != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, session.ErrUnavailable
	}
	return kernel.RecoveryCommitted, nil
}
