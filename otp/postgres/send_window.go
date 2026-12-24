package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// A family omits per-challenge, flow, target and rotating digest-key identities:
// changing those cannot restore a send allowance. Its separate HMAC domain uses
// the already pinned stable abuse key, never a raw destination or code key.
func (p lockoutProfile) sendIdentity(scope otp.DigestScopeSpec) ([32]byte, error) {
	if p.key == ([32]byte{}) {
		return [32]byte{}, ErrInvalidCommand
	}
	if _, err := otp.NewDigestScope(scope); err != nil {
		return [32]byte{}, ErrInvalidCommand
	}
	return p.sendFamilyDigest(scope.TenantID, scope.Purpose, sendFamilySubject(scope), scope.Channel, scope.Destination.Value())
}

// sendFamilySubject is the subject a family is keyed on. A password reset,
// by email or SMS, keys on its address or number alone: the same family then
// throttles a registered and an absent one, and a suppressed reset charges it
// without knowing a user, so the reset route answers identically for both.
func sendFamilySubject(scope otp.DigestScopeSpec) string {
	if scope.Purpose == otp.PurposePasswordReset && (scope.Channel == otp.ChannelEmail || scope.Channel == otp.ChannelSMS) {
		return ""
	}
	return scope.SubjectID
}

func (p lockoutProfile) sendFamilyDigest(tenant string, purpose otp.Purpose, subject string, channel otp.Channel, destination string) ([32]byte, error) {
	if p.key == ([32]byte{}) || tenant == "" || destination == "" {
		return [32]byte{}, ErrInvalidCommand
	}
	h := hmac.New(sha256.New, p.key[:])
	_, _ = h.Write([]byte("identity-otp-send-family-v1\x00"))
	for _, value := range []string{tenant, string(purpose), subject, string(channel), destination} {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// nextSendWindow proposes a rolling (now-hour, now] history from a locked
// primary snapshot. It grants no issue/delivery authority and does not mutate
// the snapshot. Bounded history survives policy revisions without refilling.
func nextSendWindow(profile otp.CodeProfile, sent []time.Time, now time.Time) ([]time.Time, error) {
	p, err := profile.Bindings()
	if err != nil || !nativeTime(now) || len(sent) > 10 || p.TTL%time.Microsecond != 0 || p.ResendInterval%time.Microsecond != 0 {
		return nil, ErrInvalidCommand
	}
	for i, at := range sent {
		if !nativeTime(at) || at.After(now) || i > 0 && (!at.After(sent[i-1]) || at.Sub(sent[i-1]) < 30*time.Second) {
			return nil, ErrInvalidCommand
		}
	}
	if retry := sendWait(p, sent, now); retry > 0 {
		return nil, sendLimitedError{retry: retry}
	}
	start := 0
	cutoff := now.Add(-time.Hour)
	for start < len(sent) && !sent[start].After(cutoff) {
		start++
	}
	next := make([]time.Time, len(sent)-start+1)
	copy(next, sent[start:])
	next[len(next)-1] = now.UTC()
	return next, nil
}

// sendLimitedError is a send family's definite refusal: the resend interval
// or the hourly send limit forbids another send for retry.
type sendLimitedError struct{ retry time.Duration }

func (e sendLimitedError) Error() string { return otp.NewSendLimitedError(e.retry).Error() }

// Is keeps owners that do not map the refusal yet on their existing
// invalid-command path; only owners that journal it change behaviour.
func (sendLimitedError) Is(target error) bool { return target == ErrInvalidCommand }

// sendWait is how long the family must wait before another send at now: the
// rest of the resend interval after the last send, or until the oldest send
// in the rolling hour leaves it when the hourly limit is reached. Zero means
// a send is allowed.
func sendWait(p otp.CodeProfileSpec, sent []time.Time, now time.Time) time.Duration {
	var wait time.Duration
	if len(sent) > 0 {
		if rest := p.ResendInterval - now.Sub(sent[len(sent)-1]); rest > wait {
			wait = rest
		}
	}
	start := 0
	cutoff := now.Add(-time.Hour)
	for start < len(sent) && !sent[start].After(cutoff) {
		start++
	}
	if len(sent)-start >= int(p.MaximumSends) {
		if rest := sent[start].Add(time.Hour).Sub(now); rest > wait {
			wait = rest
		}
	}
	return wait
}

// denySendLimited journals a send family's refusal through the invoked owner
// and command, so it is a definite finite refusal on the call and every
// same-key retry. Any other error, and a refusal on an operation the kernel
// does not allow to journal it, passes unchanged.
func denySendLimited(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, invoked identity.Command, err error) error {
	if !errors.As(err, new(sendLimitedError)) {
		return err
	}
	// An operation the kernel does not let journal the refusal keeps its
	// invalid-command path, as before its owner maps the wait.
	if spec, ok := invoked.Feature(); !ok || !kernel.OTPSendLimitedOperation(spec.Operation) {
		return err
	}
	return w.DenyFeature(ctx, owner, invoked, kernel.FeatureFailureOTPSendLimited)
}

// SendFamilyReader runs one read-only query; a pool or a Work satisfies it.
type SendFamilyReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// SendRetryAfter reads, without locking, how long the send family of scope
// must still wait under policy at database time; at least one second, and
// one second when the family no longer exists. An
// owner that maps otp.SendLimitedError calls it with its continuation's
// scope on the refused call and on every same-key replay of the journaled
// refusal, so the wait is current each time.
func (p *Contributor) SendRetryAfter(ctx context.Context, db SendFamilyReader, scope otp.DigestScopeSpec, policy otp.AttemptPolicy) (time.Duration, error) {
	if p == nil || ctx == nil || db == nil {
		return 0, ErrInvalidCommand
	}
	profile, _, err := policy.Bindings()
	if err != nil {
		return 0, ErrInvalidCommand
	}
	digest, err := p.lockout.sendIdentity(scope)
	if err != nil {
		return 0, err
	}
	return p.familyRetryAfter(ctx, db, scope.TenantID, digest, profile)
}

// familyRetryAfter reads the family's remaining wait under profile.
func (p *Contributor) familyRetryAfter(ctx context.Context, db SendFamilyReader, tenant string, digest [32]byte, profile otp.CodeProfileSpec) (time.Duration, error) {
	quoted := pgx.Identifier{p.schema}.Sanitize()
	rows, err := db.Query(ctx, `SELECT s.at,clock_timestamp() FROM `+quoted+`.send_families f LEFT JOIN LATERAL unnest(f.sent_at) WITH ORDINALITY AS s(at,n) ON true WHERE f.tenant_id=$1 AND f.scope_digest=$2 ORDER BY s.n`, tenant, digest[:])
	if err != nil {
		return 0, challengeFailure(ctx)
	}
	defer rows.Close()
	var sent []time.Time
	var now time.Time
	for rows.Next() {
		var at *time.Time
		if rows.Scan(&at, &now) != nil || len(sent) >= 10 {
			return 0, challengeFailure(ctx)
		}
		if at != nil {
			sent = append(sent, *at)
		}
	}
	if rows.Err() != nil {
		return 0, challengeFailure(ctx)
	}
	if now.IsZero() {
		// The family is gone, so its wait is unknown, but the refusal was
		// definite: report the least wait.
		return time.Second, nil
	}
	return max(sendWait(profile, sent, now), time.Second), nil
}

type lockedSendFamily struct {
	schema, tenant string
	digest         [32]byte
	purpose        otp.Purpose
	version        uint64
	sent           []time.Time
}

func (lockedSendFamily) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.send-family(redacted)"))
}

// Initialization is private issuance work. The caller must first admit the
// original flow and lock shared abuse rows in their established order. Neither
// helper can open a transaction or commit; exact replay belongs to coordinator.
func (p lockoutProfile) initializeSendFamily(ctx context.Context, query challengeQuery, exec challengeExec, schema string, scope otp.DigestScopeSpec) error {
	if ctx == nil || query == nil || exec == nil || !validSchema(schema) {
		return ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	digest, err := p.sendIdentity(scope)
	if err != nil {
		return err
	}
	quoted := pgx.Identifier{schema}.Sanitize()
	if err := p.requireKey(ctx, query, quoted); err != nil {
		return err
	}
	if _, err := exec(ctx, `INSERT INTO `+quoted+`.send_families(tenant_id,scope_digest) VALUES($1,$2) ON CONFLICT DO NOTHING`, scope.TenantID, digest[:]); err != nil {
		return challengeFailure(ctx)
	}
	return ctx.Err()
}

func (p lockoutProfile) loadSendFamily(ctx context.Context, query challengeQuery, schema string, scope otp.DigestScopeSpec) (lockedSendFamily, error) {
	if ctx == nil || query == nil || !validSchema(schema) {
		return lockedSendFamily{}, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return lockedSendFamily{}, err
	}
	digest, err := p.sendIdentity(scope)
	if err != nil {
		return lockedSendFamily{}, err
	}
	quoted := pgx.Identifier{schema}.Sanitize()
	if err := p.requireKey(ctx, query, quoted); err != nil {
		return lockedSendFamily{}, err
	}
	// Work deliberately admits only bounded scalar SQL values. Retain the
	// family lock while projecting its bounded history in ordinal order.
	rows, err := query(ctx, `SELECT f.version::text,s.at FROM (SELECT version,sent_at FROM `+quoted+`.send_families WHERE tenant_id=$1 AND scope_digest=$2 FOR UPDATE) f LEFT JOIN LATERAL unnest(f.sent_at) WITH ORDINALITY AS s(at,n) ON true ORDER BY s.n`, scope.TenantID, digest[:])
	if err != nil {
		return lockedSendFamily{}, challengeFailure(ctx)
	}
	if rows == nil {
		return lockedSendFamily{}, ErrUnavailable
	}
	defer rows.Close()
	var version string
	var sent []time.Time
	if !rows.Next() {
		if rows.Err() != nil {
			return lockedSendFamily{}, challengeFailure(ctx)
		}
		return lockedSendFamily{}, ErrInvalidCommand
	}
	for {
		var current string
		var at *time.Time
		if rows.Scan(&current, &at) != nil || version != "" && current != version || len(sent) >= 10 {
			return lockedSendFamily{}, challengeFailure(ctx)
		}
		version = current
		if at != nil {
			sent = append(sent, *at)
		} else if len(sent) != 0 {
			return lockedSendFamily{}, ErrUnavailable
		}
		if !rows.Next() {
			break
		}
	}
	if rows.Err() != nil {
		return lockedSendFamily{}, challengeFailure(ctx)
	}
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil || v == 0 || strconv.FormatUint(v, 10) != version {
		return lockedSendFamily{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return lockedSendFamily{}, err
	}
	return lockedSendFamily{schema: quoted, tenant: scope.TenantID, digest: digest, purpose: scope.Purpose, version: v, sent: sent}, nil
}

// The caller samples database time AFTER obtaining the family lock. The CAS
// also enforces cooldown against primary time at the write. It must commit this
// proposal with challenge insertion, replacement, audit, encrypted delivery and
// journal result in the SAME coordinator transaction, or roll every part back.
func persistSendWindow(ctx context.Context, exec challengeExec, row lockedSendFamily, profile otp.CodeProfile, now time.Time) error {
	p, err := profile.Bindings()
	if ctx == nil || exec == nil || row.schema == "" || row.tenant == "" || row.digest == ([32]byte{}) || row.version == 0 || row.version == ^uint64(0) || err != nil || p.Purpose != row.purpose {
		return ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next, err := nextSendWindow(profile, row.sent, now)
	if err != nil {
		return err
	}
	args := []any{row.tenant, row.digest[:], strconv.FormatUint(row.version, 10), strconv.FormatUint(row.version+1, 10), now, p.ResendInterval.Microseconds()}
	history := "ARRAY["
	for i, at := range next {
		if i != 0 {
			history += ","
		}
		history += "$" + strconv.Itoa(len(args)+1) + "::timestamptz"
		args = append(args, at)
	}
	history += "]"
	n, err := exec(ctx, `UPDATE `+row.schema+`.send_families SET sent_at=`+history+`,version=$4::numeric WHERE tenant_id=$1 AND scope_digest=$2 AND version=$3::numeric AND $5::timestamptz<=clock_timestamp() AND (cardinality(sent_at)=0 OR sent_at[cardinality(sent_at)]+$6::bigint*interval '1 microsecond'<=clock_timestamp())`, args...)
	if err != nil {
		return challengeFailure(ctx)
	}
	if n != 1 {
		return ErrInvalidCommand
	}
	return ctx.Err()
}
