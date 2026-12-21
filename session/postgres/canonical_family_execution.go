package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func (r *Repository) applyCanonicalFamilyReplay(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	spec, proof, err := nativeCanonicalFamilyReplay(command)
	if err != nil || r == nil || r.canonicalFamilyActor == "" || spec.Binding.ActorID != r.canonicalFamilyActor {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	b, feature, transition, err := w.FeatureScope(r)
	if err != nil || b != spec.Binding || feature.Operation != session.CanonicalRevokeFamilyOperation() || transition.CanonicalEventID != spec.EventID {
		return identity.FeatureReceipt{}, session.ErrInvalidSessionCommand
	}
	if err := r.requireFamilyReplaySource(ctx, w, b, feature.Operation, proof); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return r.applyFamilyRevocation(ctx, w, b, feature.Operation, proof.version)
}

func (r *Repository) checkCanonicalFamilyCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	spec, proof, err := nativeCanonicalFamilyReplay(command)
	if err != nil || r == nil || r.canonicalFamilyActor == "" || spec.Binding.ActorID != r.canonicalFamilyActor || r.maximumDuration <= 0 {
		return session.ErrInvalidSessionCommand
	}
	b, feature, transition, err := w.FeatureScope(r)
	if err != nil || b != spec.Binding || feature.Operation != session.CanonicalRevokeFamilyOperation() || transition.CanonicalEventID != spec.EventID || transition.BeforeVersion != proof.version || transition.AfterVersion != proof.version+1 {
		return session.ErrInvalidSessionCommand
	}
	bounded, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	// The original family FOR UPDATE and retired-token share lock remain held.
	// Recheck the retained source and absolute expiry after audit/outbox waits;
	// never require the intentionally revoked family to become active again.
	current, found, err := readReplayEvidenceFrom(bounded, w, r, b.TenantID, proof.lookup, true)
	if err != nil {
		return err
	}
	if !found || current != proof {
		return session.ErrUnavailable
	}
	now, err := w.DatabaseTime(bounded)
	if err != nil {
		return err
	}
	if !now.Before(proof.expires) {
		return identity.ForbiddenError{}
	}
	if r.canonicalFamilyCheckpoint {
		return r.retainCanonicalFamilyCacheEvent(bounded, w, spec)
	}
	return nil
}
