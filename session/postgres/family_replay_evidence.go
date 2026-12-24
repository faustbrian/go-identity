package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type replayEvidence struct {
	user     identity.UserID
	family   string
	version  uint64
	lookup   session.TokenDigest
	rotation identity.CommandID
	source   [32]byte
	expires  time.Time
}

type retainedReplayRow struct {
	record, hash, command                                    []byte
	user, id, family, before, expires                        string
	rotationUser, rotationID, rotationFamily, rotationBefore string
	retired, successorAbsent                                 bool
}

func (r *Repository) replayEvidenceSQL(locked bool) string {
	sql := `SELECT x.source_record::text,x.source_digest,t.user_id,t.session_id,t.family_id,t.before_version::text,t.command_id,t.expires_at::text,c.retired,x.user_id,x.session_id,x.family_id,x.before_version::text,x.successor_record IS NULL FROM ` + r.schema + `.retired_tokens t LEFT JOIN ` + r.schema + `.session_rotations x ON x.tenant_id=t.tenant_id AND x.command_id=t.command_id LEFT JOIN ` + r.schema + `.token_claims c ON c.tenant_id=t.tenant_id AND c.digest_version=t.digest_version AND c.digest=t.digest AND c.session_id=t.session_id WHERE t.tenant_id=$1 AND t.digest_version=$2 AND t.digest=$3`
	if locked {
		// Inner locking is separate from the nullable integrity joins: missing
		// retained infrastructure must be unavailable, not false absence.
		sql += ` FOR SHARE OF t`
	}
	return sql
}

func readReplayEvidenceRow(row rotationScanner) (retainedReplayRow, error) {
	var n retainedReplayRow
	err := row.Scan(&n.record, &n.hash, &n.user, &n.id, &n.family, &n.before, &n.command, &n.expires, &n.retired,
		&n.rotationUser, &n.rotationID, &n.rotationFamily, &n.rotationBefore, &n.successorAbsent)
	return n, err
}

func (n retainedReplayRow) intactEvidence(tenant identity.TenantID, lookup session.TokenDigest) (replayEvidence, error) {
	var out replayEvidence
	source, err := decodeRecord(n.record)
	if err != nil {
		return out, session.ErrUnavailable
	}
	spec, _ := source.Bindings()
	canonical, _, err := encodeRecord(source)
	if err != nil {
		return out, session.ErrUnavailable
	}
	sum := sha256.Sum256(canonical)
	vector, _ := spec.Authority.Bindings()
	life, err := source.LifetimeAcross(spec.LastActivityAt)
	if err != nil || spec.TenantID != tenant || string(spec.UserID) != n.user || spec.SessionID != n.id || spec.FamilyID != n.family || n.before != strconv.FormatUint(spec.Version, 10) || n.rotationUser != n.user || n.rotationID != n.id || n.rotationFamily != n.family || n.rotationBefore != n.before || !n.retired || spec.Lookup.KeyVersion != lookup.KeyVersion || subtle.ConstantTimeCompare(spec.Lookup.Sum[:], lookup.Sum[:]) != 1 || subtle.ConstantTimeCompare(n.hash, sum[:]) != 1 || n.expires != life.AbsoluteExpiresAt.UTC().Format(storedTimeLayout) || len(n.command) != 16 || vector.SessionFamily.Version == ^uint64(0) {
		return out, session.ErrUnavailable
	}
	rotation, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(n.command))
	if err != nil {
		return out, session.ErrUnavailable
	}
	return replayEvidence{user: spec.UserID, family: n.family, version: vector.SessionFamily.Version, lookup: lookup, rotation: rotation, source: sum, expires: life.AbsoluteExpiresAt}, nil
}

func (r *Repository) readReplayEvidence(ctx context.Context, tenant identity.TenantID, lookup session.TokenDigest) (replayEvidence, bool, error) {
	return readReplayEvidenceFrom(ctx, r.pool.Raw(), r, tenant, lookup, false)
}

// Pool observations and borrowed Work revalidation use the same projection and
// fallback. Work keeps the retired-token share lock until its owner completes.
func readReplayEvidenceFrom[R SessionRows](ctx context.Context, q SessionQueryer[R], r *Repository, tenant identity.TenantID, lookup session.TokenDigest, locked bool) (replayEvidence, bool, error) {
	rows, err := q.Query(ctx, r.replayEvidenceSQL(locked), string(tenant), int64(lookup.KeyVersion), lookup.Sum[:])
	if err != nil {
		return replayEvidence{}, false, readError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return replayEvidence{}, false, readError(ctx, err)
		}
		return replayEvidence{}, false, nil
	}
	n, err := readReplayEvidenceRow(rows)
	if err != nil || rows.Next() || rows.Err() != nil {
		return replayEvidence{}, false, session.ErrUnavailable
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return replayEvidence{}, false, readError(ctx, cause)
	}
	rows.Close()
	if n.record != nil {
		out, err := n.intactEvidence(tenant, lookup)
		return out, err == nil, err
	}
	// SQL NULL is the only disposition signal. JSON null, malformed source
	// data and half-disposed snapshots must never reach forward-only columns.
	if !n.successorAbsent {
		return replayEvidence{}, false, session.ErrUnavailable
	}
	rows, err = q.Query(ctx, r.disposedRotationMarkerSQL(), string(tenant), n.command, n.user)
	if err != nil {
		return replayEvidence{}, false, readError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return replayEvidence{}, false, readError(ctx, session.ErrUnavailable)
	}
	familyVersion, err := scanDisposedRotationMarker(rows)
	if err != nil || rows.Next() || rows.Err() != nil {
		return replayEvidence{}, false, readError(ctx, session.ErrUnavailable)
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return replayEvidence{}, false, readError(ctx, cause)
	}
	out, err := n.disposedEvidence(tenant, lookup, familyVersion)
	if err != nil {
		return replayEvidence{}, false, err
	}
	return out, true, nil
}

func (n retainedReplayRow) disposedEvidence(tenant identity.TenantID, lookup session.TokenDigest, familyVersion uint64) (replayEvidence, error) {
	before, beforeErr := strconv.ParseUint(n.before, 10, 64)
	expires, expiryErr := time.Parse(storedTimeLayout, n.expires)
	rotation, rotationErr := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(n.command))
	if n.record != nil || !n.successorAbsent || !scopeID(string(tenant)) || !scopeID(n.user) || !scopeID(n.id) || !scopeID(n.family) ||
		n.rotationUser != n.user || n.rotationID != n.id || n.rotationFamily != n.family || n.rotationBefore != n.before || !n.retired ||
		beforeErr != nil || before == 0 || before == ^uint64(0) || strconv.FormatUint(before, 10) != n.before ||
		familyVersion == 0 || familyVersion == ^uint64(0) || rotationErr != nil ||
		lookup.KeyVersion == 0 || lookup.Sum == ([32]byte{}) || !nonzeroUpdateDigest(n.hash) ||
		expiryErr != nil || !sessionReadTime(expires) || expires.UTC().Format(storedTimeLayout) != n.expires {
		return replayEvidence{}, session.ErrUnavailable
	}
	return replayEvidence{user: identity.UserID(n.user), family: n.family, version: familyVersion, lookup: lookup, rotation: rotation,
		source: [32]byte(n.hash), expires: expires}, nil
}

func scanDisposedRotationMarker(row rotationScanner) (uint64, error) {
	var cascade, generation, familyVersion string
	if err := row.Scan(&cascade, &generation, &familyVersion); err != nil {
		return 0, session.ErrUnavailable
	}
	_, cascadeErr := identity.ParseCascadeID(cascade)
	g, generationErr := strconv.ParseUint(generation, 10, 64)
	version, versionErr := strconv.ParseUint(familyVersion, 10, 64)
	if cascadeErr != nil || generationErr != nil || g == 0 || strconv.FormatUint(g, 10) != generation ||
		versionErr != nil || version == 0 || version == ^uint64(0) || strconv.FormatUint(version, 10) != familyVersion {
		return 0, session.ErrUnavailable
	}
	return version, nil
}

func (r *Repository) disposedRotationMarkerSQL() string {
	// source_family_version is the frozen source authority, not the session's
	// before_version or a possibly newer current family version. Scalar custody
	// and both original committed journals survive snapshot disposition.
	// Each journal probe keeps command order visible; a plain join can walk
	// every anonymization in a tenant through the tenant/purpose prefix.
	return `WITH selected AS MATERIALIZED (
 SELECT tenant_id,user_id,command_id,purpose,disposal_cascade_id,disposal_generation,source_family_version
 FROM ` + r.schema + `.session_rotations
 WHERE tenant_id=$1 AND command_id BETWEEN $2 AND $2 AND user_id=$3 AND source_record IS NULL AND successor_record IS NULL
 ORDER BY command_id LIMIT 1
 ) SELECT x.disposal_cascade_id,x.disposal_generation::text,x.source_family_version::text FROM selected x
 JOIN identity.user_anonymize_cascades c
   ON (c.tenant_id,c.user_id,c.cascade_id,c.generation)=(x.tenant_id,x.user_id,x.disposal_cascade_id,x.disposal_generation)
 JOIN identity.user_anonymize_consumers m
   ON (m.tenant_id,m.cascade_id,m.generation)=(c.tenant_id,c.cascade_id,c.generation)
 JOIN LATERAL (
   SELECT 1 FROM identity.commands a WHERE a.tenant_id=c.tenant_id AND a.purpose=c.operation
   AND a.command_id BETWEEN c.command_key AND c.command_key AND a.state='committed'
   ORDER BY a.command_id LIMIT 1
 ) anonymization ON true
 JOIN LATERAL (
   SELECT 1 FROM identity.commands j WHERE j.tenant_id=x.tenant_id AND j.purpose=x.purpose
   AND j.command_id BETWEEN x.command_id AND x.command_id AND j.state='committed'
   ORDER BY j.command_id LIMIT 1
 ) rotation ON true
 WHERE x.purpose='identity.session.refresh'
 AND c.operation='identity.user.anonymize' AND c.manifest_version='identity-lifecycle-consumers-v1'
 AND m.consumer_id='identity/session'`
}

func mapReplayEvidence(b identity.CommandBinding, proof replayEvidence) (identity.Command, error) {
	if b.UserID != proof.user || b.RecordID != proof.family {
		return identity.Command{}, session.ErrInvalidSessionCommand
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: session.RevokeFamilyOperation(), Fields: []identity.FeatureField{
		{Name: "expected.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: proof.version}},
		{Name: "replay.lookup.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(proof.lookup.KeyVersion)}},
		{Name: "replay.lookup.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.lookup.Sum[:]}},
		{Name: "replay.rotation-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(proof.rotation)}},
		{Name: "replay.source.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.source[:]}},
		{Name: "replay.expires-at", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: proof.expires.UTC().Format(storedTimeLayout)}},
	}})
}

func nativeReplayEvidence(command identity.Command) (replayEvidence, error) {
	var out replayEvidence
	spec, ok := command.Feature()
	if !ok || spec.Operation != session.RevokeFamilyOperation() || len(spec.Fields) != 6 || spec.Binding.ActorKind != authorization.SubjectServiceAccount {
		return out, session.ErrInvalidSessionCommand
	}
	fields := make(map[string]identity.FeatureValue, 6)
	for _, field := range spec.Fields {
		fields[field.Name] = field.Value
	}
	valid := true
	take := func(name string, kind identity.FeatureKind) identity.FeatureValue {
		value, exists := fields[name]
		delete(fields, name)
		if !exists || value.Kind != kind {
			valid = false
		}
		return value
	}
	out.version = take("expected.version", identity.FeatureUint64).Uint64
	key := take("replay.lookup.version", identity.FeatureUint64).Uint64
	digest := take("replay.lookup.digest", identity.FeatureBytes).Bytes
	rotation := take("replay.rotation-command", identity.FeatureText).Text
	source := take("replay.source.digest", identity.FeatureBytes).Bytes
	expires := take("replay.expires-at", identity.FeatureText).Text
	var err error
	out.rotation, err = identity.ParseCommandID(rotation)
	if err != nil {
		valid = false
	}
	out.expires, err = time.Parse(storedTimeLayout, expires)
	if err != nil || !sessionReadTime(out.expires) || out.expires.UTC().Format(storedTimeLayout) != expires {
		valid = false
	}
	if !valid || len(fields) != 0 || out.version == 0 || out.version == ^uint64(0) || key == 0 || key > uint64(^uint32(0)) || len(digest) != 32 || len(source) != 32 {
		return replayEvidence{}, session.ErrInvalidSessionCommand
	}
	copy(out.lookup.Sum[:], digest)
	copy(out.source[:], source)
	if out.lookup.Sum == ([32]byte{}) || out.source == ([32]byte{}) {
		return replayEvidence{}, session.ErrInvalidSessionCommand
	}
	out.lookup.KeyVersion = uint32(key)
	out.user, out.family = spec.Binding.UserID, spec.Binding.RecordID
	return out, nil
}
