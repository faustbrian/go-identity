package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Account-set custody authenticates only the browser container. The native
// owner separately fences both original sessions, their owners and CSRF state.
// Immutable lookup/time fields never change during membership or selection CAS.
type accountSetRecord struct {
	set                  session.SessionSet
	lookup               session.TokenDigest
	createdAt, expiresAt time.Time
}

const accountSetParentColumns = `p.tenant_id,p.container_id,p.origin,p.audience,p.set_version::text,p.digest_version,p.digest,p.created_at,p.expires_at,COALESCE(p.active_session_id,'')`

type accountSetStoredParent struct {
	tenant, container, origin, audience, version string
	digestVersion                                int64
	digest                                       []byte
	created, expires, active                     string
}

func (p *accountSetStoredParent) destinations() []any {
	return []any{&p.tenant, &p.container, &p.origin, &p.audience, &p.version, &p.digestVersion, &p.digest, &p.created, &p.expires, &p.active}
}

func (p accountSetStoredParent) record(members []session.SessionSetMember) (accountSetRecord, error) {
	version, versionErr := strconv.ParseUint(p.version, 10, 64)
	created, createdErr := time.Parse(storedTimeLayout, p.created)
	expires, expiresErr := time.Parse(storedTimeLayout, p.expires)
	if versionErr != nil || version == 0 || strconv.FormatUint(version, 10) != p.version ||
		createdErr != nil || expiresErr != nil || !sessionReadTime(created) || !sessionReadTime(expires) ||
		created.UTC().Format(storedTimeLayout) != p.created || expires.UTC().Format(storedTimeLayout) != p.expires || !expires.After(created) ||
		p.digestVersion <= 0 || p.digestVersion > int64(^uint32(0)) || len(p.digest) != 32 || len(members) == 0 || len(members) > 8 {
		return accountSetRecord{}, identity.UnavailableError{}
	}
	lookup := session.TokenDigest{KeyVersion: uint32(p.digestVersion)}
	copy(lookup.Sum[:], p.digest)
	if lookup.Sum == ([32]byte{}) {
		return accountSetRecord{}, identity.UnavailableError{}
	}
	set, err := session.NewSessionSet(session.SessionSetSpec{
		TenantID: identity.TenantID(p.tenant), ContainerID: p.container, Origin: p.origin, Audience: p.audience,
		Version: version, ActiveSessionID: p.active, Members: members,
	})
	if err != nil {
		return accountSetRecord{}, identity.UnavailableError{}
	}
	return accountSetRecord{set: set, lookup: lookup, createdAt: created, expiresAt: expires}, nil
}

func accountSetContext(ctx context.Context, c Config) (context.Context, context.CancelFunc, error) {
	if ctx == nil || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return nil, nil, identity.InvalidInputError{Field: "session_account_set"}
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	if bounded.Err() != nil {
		err := readError(bounded, bounded.Err())
		stop()
		return nil, nil, err
	}
	return bounded, stop, nil
}

// readAccountSet uses one statement snapshot for the parent and all bounded
// locators. A later mutation must require the exact result inside its Work;
// this read does not authorize either member or freeze concurrent selection.
func readAccountSet[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, scope session.SessionSetScope, credential session.SessionSetCredential, keys []session.DigestKey) (accountSetRecord, error) {
	if nilSessionHandle(q) || len(keys) == 0 || len(keys) > 4 {
		return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
	}
	bounded, stop, err := accountSetContext(ctx, c)
	if err != nil {
		return accountSetRecord{}, err
	}
	defer stop()
	digests := make([]session.TokenDigest, 0, len(keys))
	args := []any{string(scope.TenantID), scope.ContainerID, scope.Origin, scope.Audience}
	predicate := ""
	for i, key := range keys {
		digest, digestErr := credential.Digest(key, scope)
		if digestErr != nil {
			return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
		}
		for _, prior := range digests {
			if prior.KeyVersion == digest.KeyVersion {
				return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
			}
		}
		if i != 0 {
			predicate += " OR "
		}
		predicate += `(p.digest_version=$` + strconv.Itoa(5+2*i) + ` AND p.digest=$` + strconv.Itoa(6+2*i) + `)`
		args = append(args, int64(digest.KeyVersion), digest.Sum[:])
		digests = append(digests, digest)
	}
	schema := pgx.Identifier{c.Schema}.Sanitize()
	rows, err := q.Query(bounded, `SELECT `+accountSetParentColumns+`,COALESCE(m.slot,0)::smallint,COALESCE(m.session_id,''),COALESCE(m.family_id,''),COALESCE(m.user_id,'')
 FROM `+schema+`.session_account_sets p LEFT JOIN `+schema+`.session_account_members m USING(tenant_id,container_id)
 WHERE p.tenant_id=$1 AND p.container_id=$2 AND p.origin=$3 AND p.audience=$4 AND (`+predicate+`)
 ORDER BY m.slot LIMIT 9`, args...)
	if err != nil {
		return accountSetRecord{}, readError(bounded, err)
	}
	if nilSessionHandle(rows) {
		return accountSetRecord{}, identity.UnavailableError{}
	}
	var parent accountSetStoredParent
	var members []session.SessionSetMember
	for rows.Next() {
		var current accountSetStoredParent
		var slot int16
		var user string
		var member session.SessionSetMember
		destinations := append(current.destinations(), &slot, &member.SessionID, &member.FamilyID, &user)
		if err = rows.Scan(destinations...); err != nil {
			rows.Close()
			return accountSetRecord{}, readError(bounded, err)
		}
		if len(members) == 0 {
			parent = current
		} else if !sameAccountSetParent(parent, current) {
			rows.Close()
			return accountSetRecord{}, identity.UnavailableError{}
		}
		if len(members) == 8 || slot < 1 || slot > 8 {
			rows.Close()
			return accountSetRecord{}, identity.UnavailableError{}
		}
		member.Slot = uint8(slot)
		member.UserID = identity.UserID(user)
		members = append(members, member)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || bounded.Err() != nil {
		return accountSetRecord{}, readError(bounded, err)
	}
	if len(members) == 0 {
		return accountSetRecord{}, session.ErrSessionSetForbidden
	}
	record, err := parent.record(members)
	if err != nil {
		return accountSetRecord{}, err
	}
	spec, _ := record.set.Bindings()
	matched := false
	for _, digest := range digests {
		matched = matched || equalAccountSetDigest(record.lookup, digest)
	}
	if spec.Scope() != scope || !matched {
		return accountSetRecord{}, identity.UnavailableError{}
	}
	if err = checkAccountSetTime(bounded, q, record); err != nil {
		return accountSetRecord{}, err
	}
	return record, nil
}

func sameAccountSetParent(a, b accountSetStoredParent) bool {
	return a.tenant == b.tenant && a.container == b.container && a.origin == b.origin && a.audience == b.audience &&
		a.version == b.version && a.digestVersion == b.digestVersion && subtle.ConstantTimeCompare(a.digest, b.digest) == 1 &&
		a.created == b.created && a.expires == b.expires && a.active == b.active
}

func equalAccountSetDigest(a, b session.TokenDigest) bool {
	return a.KeyVersion == b.KeyVersion && subtle.ConstantTimeCompare(a.Sum[:], b.Sum[:]) == 1
}

func equalAccountSets(a, b session.SessionSet) bool {
	x, xErr := a.Bindings()
	y, yErr := b.Bindings()
	if xErr != nil || yErr != nil || x.Scope() != y.Scope() || x.Version != y.Version || x.ActiveSessionID != y.ActiveSessionID || len(x.Members) != len(y.Members) {
		return false
	}
	for _, member := range x.Members {
		if !slices.Contains(y.Members, member) {
			return false
		}
	}
	return true
}

func checkAccountSetTime[R SessionRows](ctx context.Context, q SessionQueryer[R], record accountSetRecord) error {
	rows, err := q.Query(ctx, `SELECT clock_timestamp()`)
	if err != nil {
		return readError(ctx, err)
	}
	if nilSessionHandle(rows) {
		return identity.UnavailableError{}
	}
	var now time.Time
	err = readSessionAdmission(rows, &now)
	rows.Close()
	if err != nil {
		return admissionError(ctx, err)
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return readError(ctx, cause)
	}
	if !sessionReadTime(now) || now.Before(record.createdAt) || !now.Before(record.expiresAt) {
		return session.ErrSessionSetForbidden
	}
	return nil
}

// requireAccountSet takes the parent's update lock before reading members.
// Taking SHARE here would allow two selectors to deadlock upgrading their
// locks. The separate member read starts after a blocked parent lock resolves,
// avoiding a pre-wait snapshot of a concurrently appended membership row.
func requireAccountSet(ctx context.Context, w kernel.Work, c Config, expected accountSetRecord) error {
	bounded, stop, err := accountSetContext(ctx, c)
	if err != nil {
		return err
	}
	defer stop()
	spec, err := expected.set.Bindings()
	if err != nil || spec.Version == 0 || len(spec.Members) == 0 || !sessionReadTime(expected.createdAt) || !sessionReadTime(expected.expiresAt) || !expected.expiresAt.After(expected.createdAt) || expected.lookup.KeyVersion == 0 || expected.lookup.Sum == ([32]byte{}) {
		return identity.InvalidInputError{Field: "session_account_set"}
	}
	binding, err := w.Scope()
	if err != nil {
		return err
	}
	if binding.TenantID != spec.TenantID {
		return session.ErrSessionSetForbidden
	}
	rows, err := w.Query(bounded, accountSetParentLockSQL(c.Schema),
		string(spec.TenantID), spec.ContainerID, spec.Origin, spec.Audience, int64(expected.lookup.KeyVersion), expected.lookup.Sum[:])
	if err != nil {
		return readError(bounded, err)
	}
	var parent accountSetStoredParent
	if !rows.Next() {
		err = rows.Err()
		rows.Close()
		if err != nil || bounded.Err() != nil {
			return readError(bounded, err)
		}
		return session.ErrSessionSetForbidden
	}
	err = rows.Scan(parent.destinations()...)
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if err != nil || rowErr != nil || bounded.Err() != nil {
		return readError(bounded, errors.Join(err, rowErr))
	}
	if extra {
		return identity.UnavailableError{}
	}
	members, err := readAccountSetMembers(bounded, w, c.Schema, spec.Scope())
	if err != nil {
		return err
	}
	current, err := parent.record(members)
	if err != nil {
		return err
	}
	if !equalAccountSets(current.set, expected.set) || !equalAccountSetDigest(current.lookup, expected.lookup) ||
		!current.createdAt.Equal(expected.createdAt) || !current.expiresAt.Equal(expected.expiresAt) {
		return session.ErrSessionSetConflict
	}
	return checkAccountSetTime(bounded, w, current)
}

func readAccountSetMembers[R SessionRows](ctx context.Context, q SessionQueryer[R], schema string, scope session.SessionSetScope) ([]session.SessionSetMember, error) {
	rows, err := q.Query(ctx, accountSetMemberLookupSQL(schema), string(scope.TenantID), scope.ContainerID)
	if err != nil {
		return nil, readError(ctx, err)
	}
	if nilSessionHandle(rows) {
		return nil, identity.UnavailableError{}
	}
	defer rows.Close()
	var members []session.SessionSetMember
	for rows.Next() {
		var slot int16
		var user string
		var member session.SessionSetMember
		if err = rows.Scan(&slot, &member.SessionID, &member.FamilyID, &user); err != nil {
			return nil, readError(ctx, err)
		}
		if len(members) == 8 || slot < 1 || slot > 8 {
			return nil, identity.UnavailableError{}
		}
		member.Slot = uint8(slot)
		member.UserID = identity.UserID(user)
		members = append(members, member)
	}
	if err = rows.Err(); err != nil || ctx.Err() != nil {
		return nil, readError(ctx, err)
	}
	return members, nil
}

func insertAccountSet(ctx context.Context, w kernel.Work, c Config, prepared session.SessionSetTransition, lookup session.TokenDigest, createdAt, expiresAt time.Time) (accountSetRecord, error) {
	before, beforeErr := prepared.Before().Bindings()
	next, nextErr := prepared.Next().Bindings()
	if beforeErr != nil || nextErr != nil || before.Version != 0 || len(before.Members) != 0 || before.ActiveSessionID != "" ||
		next.Version != 1 || len(next.Members) != 1 || next.ActiveSessionID != next.Members[0].SessionID || before.Scope() != next.Scope() ||
		lookup.KeyVersion == 0 || lookup.Sum == ([32]byte{}) || !sessionReadTime(createdAt) || !sessionReadTime(expiresAt) || !expiresAt.After(createdAt) {
		return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
	}
	bounded, stop, err := accountSetContext(ctx, c)
	if err != nil {
		return accountSetRecord{}, err
	}
	defer stop()
	binding, err := w.Scope()
	if err != nil {
		return accountSetRecord{}, err
	}
	if binding.TenantID != next.TenantID {
		return accountSetRecord{}, session.ErrSessionSetForbidden
	}
	record := accountSetRecord{set: prepared.Next(), lookup: lookup, createdAt: createdAt.UTC(), expiresAt: expiresAt.UTC()}
	if err = validateAccountSetPreparation(bounded, w, record, prepared); err != nil {
		return accountSetRecord{}, err
	}
	m := next.Members[0]
	count, err := w.Exec(bounded, accountSetFirstInsertSQL(c.Schema),
		string(next.TenantID), next.ContainerID, next.Origin, next.Audience, int64(lookup.KeyVersion), lookup.Sum[:],
		createdAt.UTC().Format(storedTimeLayout), expiresAt.UTC().Format(storedTimeLayout), m.SessionID, int16(m.Slot), m.FamilyID, string(m.UserID))
	if err = accountSetWriteResult(bounded, count, err); err != nil {
		return accountSetRecord{}, err
	}
	return record, nil
}

// Any failure must abort the existing coordinator transaction, including an
// append conflict after the parent CAS. No helper begins or commits a Work.
func advanceAccountSet(ctx context.Context, w kernel.Work, c Config, expected accountSetRecord, prepared session.SessionSetTransition) (accountSetRecord, error) {
	before, beforeErr := expected.set.Bindings()
	next, nextErr := prepared.Next().Bindings()
	if beforeErr != nil || nextErr != nil || before.Version == 0 ||
		!equalAccountSets(expected.set, prepared.Before()) || before.Scope() != next.Scope() {
		return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
	}
	var added *session.SessionSetMember
	unchanged := equalAccountSets(expected.set, prepared.Next())
	if !unchanged {
		if before.Version == ^uint64(0) || next.Version != before.Version+1 || len(next.Members) < len(before.Members) || len(next.Members) > len(before.Members)+1 {
			return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
		}
		for _, m := range before.Members {
			if !slices.Contains(next.Members, m) {
				return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
			}
		}
		for _, m := range next.Members {
			if !slices.Contains(before.Members, m) {
				member := m
				added = &member
			}
		}
		if added != nil && next.ActiveSessionID != before.ActiveSessionID {
			return accountSetRecord{}, identity.InvalidInputError{Field: "session_account_set"}
		}
	}
	if err := requireAccountSet(ctx, w, c, expected); err != nil {
		return accountSetRecord{}, err
	}
	bounded, stop, err := accountSetContext(ctx, c)
	if err != nil {
		return accountSetRecord{}, err
	}
	defer stop()
	if err = validateAccountSetPreparation(bounded, w, expected, prepared); err != nil {
		return accountSetRecord{}, err
	}
	if unchanged {
		return expected, nil
	}
	count, err := w.Exec(bounded, accountSetAdvanceSQL(c.Schema), string(before.TenantID), before.ContainerID,
		strconv.FormatUint(next.Version, 10), next.ActiveSessionID, strconv.FormatUint(before.Version, 10), before.Origin, before.Audience,
		int64(expected.lookup.KeyVersion), expected.lookup.Sum[:], expected.createdAt.UTC().Format(storedTimeLayout), expected.expiresAt.UTC().Format(storedTimeLayout))
	if err = accountSetWriteResult(bounded, count, err); err != nil {
		return accountSetRecord{}, err
	}
	if added != nil {
		count, err = w.Exec(bounded, accountSetAppendSQL(c.Schema), string(before.TenantID), before.ContainerID, int16(added.Slot), added.SessionID, added.FamilyID, string(added.UserID))
		if err = accountSetWriteResult(bounded, count, err); err != nil {
			return accountSetRecord{}, err
		}
	}
	expected.set = prepared.Next()
	return expected, nil
}

func validateAccountSetPreparation(ctx context.Context, w kernel.Work, record accountSetRecord, prepared session.SessionSetTransition) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return readError(ctx, err)
	}
	if !sessionReadTime(now) || now.Before(record.createdAt) || !now.Before(record.expiresAt) || preparedAcross(prepared, now) != nil {
		return session.ErrSessionSetForbidden
	}
	return nil
}

func accountSetWriteResult(ctx context.Context, count int64, err error) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return readError(ctx, cause)
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return identity.ConflictError{}
	}
	if err != nil {
		return readError(ctx, err)
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}
