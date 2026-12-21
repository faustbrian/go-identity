//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAnonymousCommittedUpgradeNotification(t *testing.T) {
	proveReferenceAnonymousHTTPObserved(t, true, false, false, nil, func(ctx context.Context, owner *reference.AnonymousService, original anonymous.UpgradeRecoveryRequest, historical anonymous.UpgradeResult) {
		want := anonymous.UpgradeRecord{TenantID: historical.Recovery.TenantID, CommandID: historical.Recovery.CommandID, Source: identity.SubjectID(historical.Recovery.RecordID), Target: historical.Recovery.UserID}
		var observed []anonymous.UpgradeRecord
		applied := make(map[anonymous.UpgradeRecord]bool)
		effects := 0
		hook := func(bounded context.Context, record anonymous.UpgradeRecord) error {
			deadline, ok := bounded.Deadline()
			outerDeadline, outerBounded := ctx.Deadline()
			if !ok || !outerBounded || !deadline.Before(outerDeadline) {
				t.Fatal("graph notification callback lost bounded deadline")
			}
			observed = append(observed, record)
			// An actual application commits this key and effect atomically in
			// its own store. This sink demonstrates retry acknowledgement only.
			if !applied[record] {
				applied[record] = true
				effects++
				return errors.New("synthetic application failure after apply")
			}
			return nil
		}
		first, err := owner.NotifyUpgrade(ctx, original, hook)
		if err != anonymous.ErrUpgradeHook || first.Outcome != identity.CommitOutcomeCommitted || first.Notified || first.Record != want || effects != 1 {
			t.Fatal("hook failure changed native committed mapping", err)
		}
		second, err := owner.NotifyUpgrade(ctx, original, hook)
		if err != nil || second.Outcome != identity.CommitOutcomeCommitted || !second.Notified || second.Record != want || effects != 1 || len(observed) != 2 || observed[0] != observed[1] {
			t.Fatal("notification retry changed native mapping or repeated application effect", err)
		}
		for _, substitute := range []func(*anonymous.UpgradeRecoveryRequest){
			func(r *anonymous.UpgradeRecoveryRequest) { r.TargetCSRF = r.GuestCSRF },
			func(r *anonymous.UpgradeRecoveryRequest) { r.Recovery.TenantID = "foreign-tenant" },
			func(r *anonymous.UpgradeRecoveryRequest) { r.Recovery.CommandID = r.Preparation.CommandID },
		} {
			denied := original
			substitute(&denied)
			out, err := owner.NotifyUpgrade(ctx, denied, hook)
			if err == nil || out.Notified || out.Record != (anonymous.UpgradeRecord{}) || len(observed) != 2 {
				t.Fatal("changed original possession/scope reached notification hook")
			}
		}
		if _, err := owner.NotifyUpgrade(ctx, original, nil); err != anonymous.ErrInvalidInput || len(observed) != 2 {
			t.Fatal("absent hook enabled implicit notification", err)
		}
		after, err := owner.RecoverUpgrade(ctx, original)
		if err != nil || after.Outcome != historical.Outcome || after.Preparation != historical.Preparation || after.Recovery != historical.Recovery || !after.Replayed || after.Session.Token != (session.Token{}) || after.CSRFToken != (session.CSRFToken{}) {
			t.Fatal("notification altered ordinary recovery or redelivered credentials", err)
		}
	})
}
