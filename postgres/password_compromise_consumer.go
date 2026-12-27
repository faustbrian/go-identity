package postgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// PasswordCompromiseConsumerContributor is a registered synchronous consumer
// of the password compromise cascade. After the compromise owner's
// ApplyFeature succeeds, the coordinator invokes every such contributor in
// the command's plan, in plan order, inside the same Work, and records the
// outcome each returns; the cascade admission acknowledges them in the same
// commit. Only the kernel records an outcome, from the contributor it
// invoked, so no other participant can vouch for a consumer. An error, a
// panic or an outcome other than applied or not_applicable aborts the whole
// compromise. identity/password is the owner itself and is acknowledged by
// the kernel once the owner's ApplyFeature succeeds.
type PasswordCompromiseConsumerContributor interface {
	Contributor
	RecoveryContributor
	// PasswordCompromiseConsumer names the consumer: identity/session,
	// capability/postgres or identity/mfa.
	PasswordCompromiseConsumer() string
	ApplyPasswordCompromiseConsumer(context.Context, Work) (StatusConsumerOutcome, error)
}

func synchronousPasswordCompromiseConsumer(consumer string) bool {
	switch consumer {
	case "identity/session", "capability/postgres", "identity/mfa":
		return true
	}
	return false
}

// validatePasswordCompromiseConsumers requires a compromise plan to select
// every registered consumer contributor, each naming a distinct synchronous
// consumer, so no plan can skip one. Every other plan entry must hold one of
// the feature plan's base roles.
func validatePasswordCompromiseConsumers(r *ContributorRegistry, feature ContributorDescriptor, entries []registeredContributor) error {
	for _, entry := range entries {
		_, consumer := entry.contributor.(PasswordCompromiseConsumerContributor)
		base := entry.descriptor == feature || entry.descriptor.Owner == "identity/postgres" || entry.descriptor.Owner == "audit/postgres" || entry.descriptor.Owner == "outbox/postgres"
		if consumer == base {
			return invalidPlan()
		}
	}
	seen := map[string]bool{}
	for _, entry := range r.state.entries {
		c, ok := entry.contributor.(PasswordCompromiseConsumerContributor)
		if !ok {
			continue
		}
		consumer := c.PasswordCompromiseConsumer()
		if !synchronousPasswordCompromiseConsumer(consumer) || seen[consumer] ||
			!slices.ContainsFunc(entries, func(e registeredContributor) bool { return e.descriptor == entry.descriptor }) {
			return invalidPlan()
		}
		seen[consumer] = true
	}
	return nil
}

// applyPasswordCompromiseConsumers runs after the owner's successful
// ApplyFeature and before lifecycle staging and admission.
func applyPasswordCompromiseConsumers(ctx context.Context, w Work, entries []registeredContributor) error {
	if w.state.passwordCompromiseOutcomes != nil || w.state.passwordCompromiseConsumer != nil {
		return w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	outcomes := map[string]StatusConsumerOutcome{"identity/password": StatusConsumerApplied}
	for _, entry := range entries {
		c, ok := entry.contributor.(PasswordCompromiseConsumerContributor)
		if !ok {
			continue
		}
		consumer := c.PasswordCompromiseConsumer()
		outcome, err := invokePasswordCompromiseConsumer(ctx, w, c)
		if err != nil {
			_, _, _, safe := abortClassification(err)
			return w.fail(ctx, safe)
		}
		if err := w.usable(); err != nil {
			return err
		}
		if !synchronousPasswordCompromiseConsumer(consumer) || (outcome != StatusConsumerApplied && outcome != StatusConsumerNotApplicable) {
			return w.fail(ctx, invalidPasswordCompromiseCascade())
		}
		if _, dup := outcomes[consumer]; dup {
			return w.fail(ctx, invalidPasswordCompromiseCascade())
		}
		outcomes[consumer] = outcome
	}
	w.state.passwordCompromiseOutcomes = outcomes
	return nil
}

// invokePasswordCompromiseConsumer scopes the Work to this one contributor
// for the duration of its call, and clears it even when it panics.
func invokePasswordCompromiseConsumer(ctx context.Context, w Work, c PasswordCompromiseConsumerContributor) (outcome StatusConsumerOutcome, err error) {
	w.state.passwordCompromiseConsumer = c
	defer func() {
		w.state.passwordCompromiseConsumer = nil
		if recover() != nil {
			outcome, err = "", identity.UnavailableError{}
		}
	}()
	return c.ApplyPasswordCompromiseConsumer(ctx, w)
}

// PasswordCompromiseConsumerScope returns the compromise's frozen binding and
// lifecycle to the consumer contributor the kernel is invoking right now.
// Any other caller, including the compromise owner, is refused without IO.
func (w Work) PasswordCompromiseConsumerScope(c PasswordCompromiseConsumerContributor) (identity.CommandBinding, LifecyclePlan, error) {
	if w.usable() != nil || w.state.feature == nil || w.state.lifecycle == nil || !passwordCompromiseCascadeSelected(w.state.feature.Operation) ||
		!sameParticipant(w.state.passwordCompromiseConsumer, c) {
		return identity.CommandBinding{}, LifecyclePlan{}, invalidWork()
	}
	return w.state.binding, w.state.lifecycle.plan, nil
}

// RecoverPasswordCompromiseConsumer is a consumer contributor's recovery: its
// acknowledgement commits atomically with the compromise's cascade, so a
// retained cascade with its acknowledgement is Committed, no cascade is
// NotCommitted, and a cascade without its acknowledgement is Unknown.
func (w RecoveryWork) RecoverPasswordCompromiseConsumer(ctx context.Context, c PasswordCompromiseConsumerContributor) (RecoveryStatus, error) {
	if ctx == nil || w.usable() != nil || w.state.plan.feature == nil || !passwordCompromiseCascadeSelected(w.state.plan.feature.Operation) ||
		!sameParticipant(w.state.entry.contributor, c) || !synchronousPasswordCompromiseConsumer(c.PasswordCompromiseConsumer()) {
		return RecoveryUnknown, invalidWork()
	}
	b, err := w.Scope()
	if err != nil {
		return RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, `SELECT a.consumer_id IS NOT NULL FROM identity.status_cascades c
 LEFT JOIN identity.status_consumer_acknowledgements a ON (a.tenant_id,a.cascade_id,a.consumer_id)=(c.tenant_id,c.cascade_id,$4)
 WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.operation=$3`, string(b.CommandID), string(b.TenantID), b.OperationID, c.PasswordCompromiseConsumer())
	if err != nil {
		return RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return RecoveryUnknown, err
		}
		return RecoveryNotCommitted, nil
	}
	var acknowledged bool
	if err := rows.Scan(&acknowledged); err != nil || rows.Next() || !acknowledged {
		return RecoveryUnknown, identity.UnavailableError{}
	}
	return RecoveryCommitted, rows.Err()
}
