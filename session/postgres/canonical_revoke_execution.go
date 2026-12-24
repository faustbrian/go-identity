package postgres

import (
	"context"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// This internal scope projection is not a command conversion. Each caller
// retains the original selected command and exact operation/schema/event.
type revokeOneScope struct {
	binding   identity.CommandBinding
	target    session.Session
	operation identity.FeatureOperation
	eventID   identity.LifecycleEventID
}

func revokeOneCommandScope(command session.SessionCommand) (revokeOneScope, bool) {
	if one, ok := command.RevokeOne(); ok {
		return revokeOneScope{binding: one.Binding, target: one.Session, operation: session.RevokeOneOperation()}, true
	}
	if one, ok := command.CanonicalRevokeOne(); ok {
		return revokeOneScope{binding: one.Binding, target: one.Session, operation: session.CanonicalRevokeOneOperation(), eventID: one.EventID}, true
	}
	return revokeOneScope{}, false
}

func (r *Repository) applyCanonicalRevokeOne(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	native, source, err := nativeCanonicalRevokeIntent(command)
	if err != nil || r == nil || r.issueAdmission == nil || r.maximumDuration <= 0 {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	one, _ := revokeOneCommandScope(native)
	spec, _ := one.target.Bindings()
	b, feature, transition, err := w.FeatureScope(r)
	if err != nil || b != one.binding || feature.Operation != one.operation || transition.CanonicalEventID != one.eventID || transition.BeforeVersion != spec.Version || transition.AfterVersion != spec.Version+1 {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if err := r.requireRevokeIntentSource(ctx, w, one, source); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return r.applySingleSessionRevocation(ctx, w, r, b, feature, transition, one.target)
}

func (r *Repository) requireRevokeIntentSource(ctx context.Context, w kernel.Work, one revokeOneScope, source *revokeSource) error {
	if r == nil || r.issueAdmission == nil || source == nil {
		return session.ErrInvalidSessionCommand
	}
	if source.csrf != (r.cookieRevoke != nil) {
		return identity.ForbiddenError{}
	}
	if err := r.requireRevokeSource(ctx, w, one.binding, one.target, source); err != nil {
		return err
	}
	if source.csrf {
		return RequireCSRF(ctx, w, Config{Schema: strings.Trim(r.schema, "\""), MaximumDuration: r.maximumDuration}, source.record, r.cookieRevoke.token, r.cookieRevoke.key)
	}
	return nil
}

// The original session/family and authority locks remain held after the sole
// mutation. Recheck original time and time-sensitive authority after audit and
// outbox waits, without requiring the self-revoked row to become active again.
func (r *Repository) checkCanonicalRevokeOneCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	native, source, err := nativeCanonicalRevokeIntent(command)
	if err != nil || r == nil || r.issueAdmission == nil || r.maximumDuration <= 0 {
		return session.ErrInvalidSessionCommand
	}
	one, _ := revokeOneCommandScope(native)
	spec, _ := one.target.Bindings()
	b, feature, transition, err := w.FeatureScope(r)
	if err != nil || b != one.binding || feature.Operation != one.operation || transition.CanonicalEventID != one.eventID || transition.BeforeVersion != spec.Version || transition.AfterVersion != spec.Version+1 || source.csrf != (r.cookieRevoke != nil) {
		return session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	if source.reference != nil {
		if err := r.resolveRevokeCallerReference(bounded, w, b, one.target, source); err != nil {
			return err
		}
	}
	for _, record := range []session.Session{source.record, one.target} {
		if err := r.requireRevokeRecordAuthority(bounded, w, record, b); err != nil {
			return err
		}
	}
	now, err := w.DatabaseTime(bounded)
	if err != nil {
		return err
	}
	at, err := source.record.DeadlineInstant(now)
	if err != nil {
		return identity.ForbiddenError{}
	}
	lifetime, err := source.record.Lifetime(at)
	if err != nil || !at.Before(lifetime.ExpiresAt) || !now.Before(source.until) || source.until.After(now.Add(20*time.Second)) {
		return identity.ForbiddenError{}
	}
	if r.canonicalCacheCheckpoint {
		return r.retainCanonicalSessionCacheEvent(bounded, w, one)
	}
	return nil
}
