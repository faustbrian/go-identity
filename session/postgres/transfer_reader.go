package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// NewTransferredSessionService selects the native primary reader for one
// response-only target and direct email/password provenance. The optional
// TransferMigrationSource suffix must already be installed on the selected
// schema. The caller retains the pool and clock. Construction performs no IO.
// This does not enable issuance, ordinary admission, refresh or cached fallback.
func NewTransferredSessionService(pool *database.Pool, c SessionServiceConfig, target session.SessionTransferTarget) (*session.TransferredSessionService, error) {
	if c.Profile.AuthenticationMethod != "password" || c.Profile.CredentialKind != identity.CredentialPassword || c.Profile.CredentialOwner != "identity/password" ||
		!scopeID(target.Audience()) || target.Delivery() != session.TransferResponseOnly || target.Audience() != c.Validation.Audience {
		return nil, session.ErrInvalidInput
	}
	primary, profile, err := newPasswordSessionReader(pool, c, false)
	if err != nil {
		return nil, err
	}
	base, err := session.NewProfileSessionService(primary, c.Validation, session.AuthenticationVerified, profile)
	if err != nil {
		return nil, err
	}
	reader := &nativeTransferReader{
		primary: primary, target: target,
		query: strings.ReplaceAll(transferPairSQL, "@schema@", primary.native.schema),
	}
	return session.NewTransferredSessionService(base, target, reader)
}

type nativeTransferReader struct {
	primary *primarySessionReader
	target  session.SessionTransferTarget
	query   string
}

type nativeTransferPair struct{ child, source primaryStoredRow }

// The child lookup uses the existing unique tenant/digest index; the sidecar
// and source are then exact tenant-scoped keys. OFFSET 0 retains those two
// correlated point lookups: PostgreSQL otherwise reordered the joins through
// all sibling sessions and links in a large family. The final predicates still
// require the pinned versions and same physical family and owner.
const transferPairSQL = `SELECT
 c.record::text,c.state,f.state,f.version::text,c.expires_at,c.tenant_id,c.session_id,c.user_id,c.family_id,c.version::text,c.family_version::text,c.digest_version,c.digest,
 s.record::text,s.state,f.state,f.version::text,s.expires_at,s.tenant_id,s.session_id,s.user_id,s.family_id,s.version::text,s.family_version::text,s.digest_version,s.digest
 FROM @schema@.sessions c
 CROSS JOIN LATERAL (
   SELECT l.source_session_id,l.source_version,l.source_family_version
   FROM @schema@.session_transfer_links l
   WHERE l.tenant_id=c.tenant_id AND l.child_session_id=c.session_id
     AND l.target_origin=$4 AND l.target_audience=$5 AND l.delivery='response'
   OFFSET 0
 ) l
 JOIN LATERAL (
   SELECT s.record,s.state,s.expires_at,s.tenant_id,s.session_id,s.user_id,s.family_id,s.version,s.family_version,s.digest_version,s.digest
   FROM @schema@.sessions s
   WHERE s.tenant_id=c.tenant_id AND s.session_id=l.source_session_id
   OFFSET 0
 ) s ON s.user_id=c.user_id AND s.family_id=c.family_id
 JOIN @schema@.families f ON f.tenant_id=c.tenant_id AND f.family_id=c.family_id AND f.user_id=c.user_id
 WHERE c.tenant_id=$1 AND c.digest_version=$2 AND c.digest=$3
 AND c.state='active' AND s.state='active' AND f.state='active' AND c.version=1 AND s.version=l.source_version
 AND c.family_version=l.source_family_version AND s.family_version=l.source_family_version AND f.version=l.source_family_version
 AND NOT EXISTS (SELECT 1 FROM @schema@.session_transfer_links ancestor WHERE ancestor.tenant_id=s.tenant_id AND ancestor.child_session_id=s.session_id)`

func (r *nativeTransferReader) readPair(ctx context.Context, tenant identity.TenantID, digest session.TokenDigest) (nativeTransferPair, error) {
	conn, err := r.primary.native.pool.Acquire(ctx)
	if err != nil {
		return nativeTransferPair{}, readError(ctx, err)
	}
	defer conn.Release()
	var pair nativeTransferPair
	args := append(pair.child.destinations(), pair.source.destinations()...)
	if err := conn.QueryRow(ctx, r.query, string(tenant), int64(digest.KeyVersion), digest.Sum[:], r.target.Origin(), r.target.Audience()).Scan(args...); err != nil {
		return nativeTransferPair{}, readError(ctx, err)
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return nativeTransferPair{}, readError(ctx, cause)
	}
	return pair, nil
}

func (r *nativeTransferReader) ObserveTransferredSession(ctx context.Context, lookup session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
	if r == nil || r.primary == nil || ctx == nil || lookup.Target != r.target || !scopeID(string(lookup.TenantID)) || len(lookup.Digests) < 1 || len(lookup.Digests) > 4 {
		return session.TransferredSessionObservation{}, session.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.primary.native.maximumDuration)
	defer cancel()
	if bounded.Err() != nil {
		return session.TransferredSessionObservation{}, readError(bounded, bounded.Err())
	}
	start := r.primary.clock.Now()
	if !sessionReadTime(start) {
		return session.TransferredSessionObservation{}, session.ErrUnavailable
	}
	var found nativeTransferPair
	var selected session.TokenDigest
	for i, digest := range lookup.Digests {
		if digest.KeyVersion == 0 || digest.Sum == ([32]byte{}) {
			return session.TransferredSessionObservation{}, session.ErrInvalidInput
		}
		for _, prior := range lookup.Digests[:i] {
			if prior.KeyVersion == digest.KeyVersion {
				return session.TransferredSessionObservation{}, session.ErrInvalidInput
			}
		}
		pair, err := r.readPair(bounded, lookup.TenantID, digest)
		if errors.Is(err, ErrRecordAbsent) {
			continue
		}
		if err != nil {
			return session.TransferredSessionObservation{}, err
		}
		if selected.KeyVersion != 0 {
			return session.TransferredSessionObservation{}, session.ErrUnauthenticated
		}
		found, selected = pair, digest
	}
	if selected.KeyVersion == 0 {
		return session.TransferredSessionObservation{}, session.ErrUnauthenticated
	}
	child, err := found.child.decode(lookup.TenantID, "", &selected)
	if err != nil {
		return session.TransferredSessionObservation{}, err
	}
	source, err := found.source.decode(lookup.TenantID, "", nil)
	if err != nil {
		return session.TransferredSessionObservation{}, err
	}
	if err := session.ValidateTransferredSession(source.Session, child.Session, r.target, r.primary.clock.Now()); err != nil {
		return session.TransferredSessionObservation{}, err
	}
	// The verified child retains the same subject/credential/policy authority.
	// Read those owners once from the original source, then recheck the full
	// linked physical pair. Neither repeat nor child projection renews time.
	parentObservation, err := r.primary.observeCredential(bounded, source, start)
	if err != nil {
		return session.TransferredSessionObservation{}, err
	}
	last, err := r.readPair(bounded, lookup.TenantID, selected)
	if errors.Is(err, ErrRecordAbsent) || err == nil && !reflect.DeepEqual(found, last) {
		return session.TransferredSessionObservation{}, session.ErrUnauthenticated
	}
	if err != nil {
		return session.TransferredSessionObservation{}, err
	}
	return finishTransferObservation(parentObservation, child)
}

func finishTransferObservation(parent session.SessionObservation, child StoredSession) (session.TransferredSessionObservation, error) {
	current, err := parent.Current.Bindings()
	b, recordErr := child.Session.Bindings()
	vector, vectorErr := b.Authority.Bindings()
	keys, keyErr := SessionAuthorityKeys(b.TenantID, b.UserID, b.FamilyID, b.SessionID)
	if err != nil || recordErr != nil || vectorErr != nil || keyErr != nil {
		return session.TransferredSessionObservation{}, session.ErrUnavailable
	}
	if vector.Session.ScopeKey != keys.Session || child.CurrentFamilyVersion != current.SessionFamily.Version {
		return session.TransferredSessionObservation{}, session.ErrUnauthenticated
	}
	current.Session = vector.Session
	childCurrent, err := session.NewAuthoritySnapshot(current)
	if err != nil {
		return session.TransferredSessionObservation{}, session.ErrUnavailable
	}
	return session.TransferredSessionObservation{
		Source: parent,
		Child: session.SessionObservation{
			Session: child.Session, Current: childCurrent, Active: true,
			ReadStartedAt: parent.ReadStartedAt, ValidUntil: parent.ValidUntil,
		},
	}, nil
}
