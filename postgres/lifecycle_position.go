package postgres

import identity "github.com/faustbrian/go-identity"

// Advance only for an accepted native outbox batch. The dispatcher supplies
// its same staged secondary and optional signup-session records; event bytes
// and the outbox's immutable replay keys are unchanged. The existing tenant
// transaction lock orders positions and the terminal commit owns visibility.
func advanceStagedLifecyclePositions(w Work, additional func() (StagedLifecycle, error), passkeySession bool) error {
	events, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	if len(events) != 1 {
		return w.fail(w.state.ctx, invalidLifecycle())
	}
	if additional != nil {
		event, err := additional()
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		events = append(events, event)
	}
	if passkeySession {
		event, present, err := w.StagedPasskeyRegistrationSessionLifecycle()
		if err != nil || !present {
			return w.fail(w.state.ctx, invalidLifecycle())
		}
		events = append(events, event)
	}
	plan := w.state.execution.reservation.plan
	if plan.passkeyRegistration != nil || plan.magicLinkRegistration != nil {
		// The original primary event addresses the anonymous registration flow.
		// Only these closed same-Work profiles establish the actually created
		// user through their validated creation event. Attribute the original
		// event for counting only; never change the persisted envelope.
		user := w.state.registrationUser
		if user == nil || user.ID == "" || len(events) < 2 || events[1].UserID != user.ID ||
			events[1].SubjectType != "user" || events[1].SubjectID != string(user.ID) ||
			events[0].UserID != "" && events[0].UserID != user.ID {
			return w.fail(w.state.ctx, invalidLifecycle())
		}
		events[0].UserID = user.ID
	}
	return writeLifecyclePositions(w, events)
}

func writeLifecyclePositions(w Work, events []StagedLifecycle) error {
	if err := w.usable(); err != nil {
		return err
	}
	if len(events) == 0 || len(events) > 3 {
		return w.fail(w.state.ctx, invalidLifecycle())
	}
	binding := w.state.binding
	subjectCounts := make(map[identity.UserID]int32, len(events))
	for i, event := range events {
		if event.TenantID != binding.TenantID || event.CommandID != binding.CommandID || event.ID == "" {
			return w.fail(w.state.ctx, invalidLifecycle())
		}
		for _, prior := range events[:i] {
			if prior.EventIndex == event.EventIndex || prior.ID == event.ID {
				return w.fail(w.state.ctx, invalidLifecycle())
			}
		}
		if event.UserID != "" && event.SubjectType != deploymentAuthoritySubject {
			subjectCounts[event.UserID]++
		}
	}
	// An anonymous command's outbox event may have no user even though its
	// native session insert belongs to a verified user. Count that effect
	// exactly once, without changing counts already backed by actual events.
	issuedSubject := w.state.issuedSessionPositionSubject
	if issuedSubject != "" && subjectCounts[issuedSubject] == 0 {
		subjectCounts[issuedSubject] = 1
	}
	// The native upgrade keeps the permanent target in the event envelope,
	// but the original Work also disposes the distinct source guest. Count
	// that kernel-owned effect without rewriting the retained lifecycle event.
	var disposedSubject identity.UserID
	if w.state.feature != nil && w.state.feature.Operation == anonymousUpgradeOperation() {
		disposal := w.state.anonymousDisposal
		if disposal == nil || len(events) != 1 || events[0].EventType != "anonymous.upgraded.v1" ||
			events[0].SubjectType != "anonymous" || events[0].SubjectID != binding.RecordID || events[0].UserID != binding.UserID ||
			disposal.after.ID == "" || disposal.after.ID == binding.UserID || string(disposal.after.ID) != binding.RecordID ||
			disposal.after.TenantID != binding.TenantID {
			return w.fail(w.state.ctx, invalidLifecycle())
		}
		disposedSubject = disposal.after.ID
		subjectCounts[disposedSubject] = 1
	}
	for user, count := range subjectCounts {
		updated, err := w.Exec(w.state.ctx, advanceLifecyclePositionSQL, string(binding.TenantID), string(user), count)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		if (user == issuedSubject || user == disposedSubject) && updated != 1 {
			return w.fail(w.state.ctx, invalidLifecycle())
		}
	}
	return nil
}

// Only a real native user has a position. Deployment, pending flow and other
// non-user event scopes cannot manufacture one. The numeric domain rejects
// overflow without wrapping. Existing command custody excludes replays from
// this phase, and any later commit failure rolls the increment back.
const advanceLifecyclePositionSQL = `INSERT INTO identity.lifecycle_positions AS tracked (tenant_id,user_id,position)
 SELECT tenant_id,user_id,$3::integer FROM identity.users WHERE tenant_id=$1 AND user_id=$2
 ON CONFLICT (tenant_id,user_id) DO UPDATE SET position=tracked.position+EXCLUDED.position`
