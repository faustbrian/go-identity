package anonymous_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
)

// The fake stands only at the native recovery boundary. Native integration
// tests separately prove original possession and durable command recovery.
type upgradeRecoveryFunc func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error)

func (f upgradeRecoveryFunc) RecoverUpgrade(ctx context.Context, r anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
	return f(ctx, r)
}

func notificationRequest(t testing.TB) anonymous.UpgradeRecoveryRequest {
	t.Helper()
	r := upgradeRequest(t)
	preparation, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	source, _ := r.Plan.Source.Record()
	p := identity.RecoveryQuery{CommandID: preparation, TenantID: r.TenantID, UserID: identity.UserID(r.Plan.Target), ActorID: identity.ActorID(r.Plan.Target), ActorKind: authorization.SubjectUser, OperationID: "identity.anonymous.upgrade"}
	q := p
	q.CommandID, q.RecordID = command, string(source.UserID)
	return anonymous.UpgradeRecoveryRequest{Preparation: p, Recovery: q, TargetSession: r.TargetSession, TargetCSRF: r.TargetCSRF, Guest: r.Guest, GuestCSRF: r.GuestCSRF, Origin: r.Origin, Network: r.Network, Device: r.Device}
}

func recoveredUpgrade(r anonymous.UpgradeRecoveryRequest) anonymous.UpgradeResult {
	return anonymous.UpgradeResult{Outcome: identity.CommitOutcomeCommitted, Preparation: r.Preparation, Recovery: r.Recovery, Replayed: true}
}

func TestUpgradeNotificationRetriesSameCommittedMappingWithoutRepeatingTransfer(t *testing.T) {
	r := notificationRequest(t)
	want := anonymous.UpgradeRecord{TenantID: r.Recovery.TenantID, CommandID: r.Recovery.CommandID, Source: identity.SubjectID(r.Recovery.RecordID), Target: r.Recovery.UserID}
	var observed []anonymous.UpgradeRecord
	applied := make(map[anonymous.UpgradeRecord]bool)
	applicationEffects := 0
	fail := true
	n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(_ context.Context, request anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
		if request != r {
			t.Fatal("notification replaced original recovery possession")
		}
		return recoveredUpgrade(request), nil
	}), func(ctx context.Context, record anonymous.UpgradeRecord) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("hook has no bounded deadline")
		}
		observed = append(observed, record)
		// A real application commits this key and effect in one transaction.
		if !applied[record] {
			applied[record] = true
			applicationEffects++
		}
		if fail {
			fail = false
			return errors.New("synthetic sensitive hook failure")
		}
		return nil
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	first, err := n.NotifyUpgrade(context.Background(), r)
	if err != anonymous.ErrUpgradeHook || first.Outcome != identity.CommitOutcomeCommitted || first.Notified || first.Record != want {
		t.Fatal("hook failure changed committed upgrade or its mapping", err)
	}
	second, err := n.NotifyUpgrade(context.Background(), r)
	if err != nil || !second.Notified || second.Outcome != identity.CommitOutcomeCommitted || second.Record != want || len(observed) != 2 || observed[0] != observed[1] || applicationEffects != 1 {
		t.Fatal("retry changed mapping or repeated application transfer", err)
	}
}

func TestUpgradeNotificationRequiresExactCommittedOwnerOutcome(t *testing.T) {
	r := notificationRequest(t)
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeInvalid, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress, identity.CommitOutcomeConflict, identity.CommitOutcomeCommitted} {
		t.Run(fmt.Sprint(outcome), func(t *testing.T) {
			called := false
			n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
				result := recoveredUpgrade(r)
				result.Outcome = outcome
				return result, nil
			}), func(context.Context, anonymous.UpgradeRecord) error { called = true; return nil }, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			result, err := n.NotifyUpgrade(context.Background(), r)
			if err != nil || result.Notified != (outcome == identity.CommitOutcomeCommitted) || called != result.Notified || result.Outcome != outcome {
				t.Fatal("uncommitted outcome notified or committed outcome lost", err)
			}
		})
	}
	for _, change := range []func(*anonymous.UpgradeResult){
		func(out *anonymous.UpgradeResult) { out.Recovery.RecordID = "AAAAAAAAAAAAAAAAAAAAAw" },
		func(out *anonymous.UpgradeResult) { out.Recovery.UserID = "other-target" },
		func(out *anonymous.UpgradeResult) { out.Recovery.TenantID = "foreign-tenant" },
		func(out *anonymous.UpgradeResult) { out.Recovery.CommandID = out.Preparation.CommandID },
		func(out *anonymous.UpgradeResult) { out.Preparation = out.Recovery },
	} {
		n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
			out := recoveredUpgrade(r)
			change(&out)
			return out, nil
		}), func(context.Context, anonymous.UpgradeRecord) error {
			t.Fatal("foreign mapping reached hook")
			return nil
		}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := n.NotifyUpgrade(context.Background(), r); err == nil || out.Notified || out.Record != (anonymous.UpgradeRecord{}) {
			t.Fatal("foreign owner outcome accepted")
		}
	}
}

func TestUpgradeNotificationDenialCancellationAndInvalidConfigurationNeverInvokeHook(t *testing.T) {
	r := notificationRequest(t)
	denied := identity.ForbiddenError{}
	recovery := upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
		return anonymous.UpgradeResult{}, denied
	})
	hook := func(context.Context, anonymous.UpgradeRecord) error {
		t.Fatal("denied recovery invoked hook")
		return nil
	}
	for _, invalid := range []struct {
		recovery anonymous.UpgradeRecoverySource
		hook     anonymous.UpgradeHook
		duration time.Duration
	}{{nil, hook, time.Second}, {recovery, nil, time.Second}, {recovery, hook, 0}, {recovery, hook, -time.Second}} {
		if _, err := anonymous.NewUpgradeNotifier(invalid.recovery, invalid.hook, invalid.duration); err != anonymous.ErrInvalidInput {
			t.Fatal("invalid notifier configuration accepted", err)
		}
	}
	n, err := anonymous.NewUpgradeNotifier(recovery, hook, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.NotifyUpgrade(context.Background(), r); !errors.Is(err, denied) {
		t.Fatal("original possession denial changed", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := n.NotifyUpgrade(ctx, r); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled call reached recovery or lost cancellation", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := n.NotifyUpgrade(nil, r); err != anonymous.ErrInvalidInput {
		t.Fatal("nil context admitted", err)
	}
	var zero anonymous.UpgradeNotifier
	if _, err := zero.NotifyUpgrade(context.Background(), r); err != anonymous.ErrInvalidInput {
		t.Fatal("zero notifier admitted", err)
	}
	invalid := r
	invalid.Recovery.UserID = identity.UserID(invalid.Recovery.RecordID)
	if _, err := n.NotifyUpgrade(context.Background(), invalid); err != anonymous.ErrInvalidInput {
		t.Fatal("invalid mapping admitted", err)
	}
}

func TestUpgradeNotificationUnknownErrorPreservesOutcomeWithoutMapping(t *testing.T) {
	r := notificationRequest(t)
	unknown := identity.UnknownCommitError{CommandID: r.Recovery.CommandID}
	n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
		out := recoveredUpgrade(r)
		out.Outcome, out.RetryAfter = identity.CommitOutcomeUnknown, time.Second
		return out, unknown
	}), func(context.Context, anonymous.UpgradeRecord) error { t.Fatal("unknown upgrade notified"); return nil }, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.NotifyUpgrade(context.Background(), r)
	if !errors.Is(err, unknown) || out.Outcome != identity.CommitOutcomeUnknown || out.RetryAfter != time.Second || out.Notified || out.Record != (anonymous.UpgradeRecord{}) {
		t.Fatal("unknown outcome changed or emitted mapping", err)
	}
}

func TestUpgradeNotificationHookPanicAndCancellationDoNotChangeCommit(t *testing.T) {
	r := notificationRequest(t)
	for _, mode := range []string{"panic", "cancel-after-recovery", "cancel-in-hook"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
				if mode == "cancel-after-recovery" {
					cancel()
				}
				return recoveredUpgrade(r), nil
			}), func(context.Context, anonymous.UpgradeRecord) error {
				if mode == "cancel-after-recovery" {
					t.Fatal("cancelled call notified")
				}
				if mode == "panic" {
					panic("synthetic sensitive callback payload")
				}
				cancel()
				return nil
			}, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			out, err := n.NotifyUpgrade(ctx, r)
			wantErr := error(context.Canceled)
			if mode == "panic" {
				wantErr = anonymous.ErrUpgradeHook
			}
			if err != wantErr || out.Outcome != identity.CommitOutcomeCommitted || out.Notified || out.Record.CommandID != r.Recovery.CommandID {
				t.Fatal("hook failure changed upgrade outcome or lost original mapping", err)
			}
		})
	}
}

func TestUpgradeNotificationForbidsImplicitMappingDisclosure(t *testing.T) {
	r := notificationRequest(t)
	record := anonymous.UpgradeRecord{TenantID: r.Recovery.TenantID, CommandID: r.Recovery.CommandID, Source: identity.SubjectID(r.Recovery.RecordID), Target: r.Recovery.UserID}
	n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
		return recoveredUpgrade(r), nil
	}), func(context.Context, anonymous.UpgradeRecord) error { return nil }, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{record, anonymous.UpgradeNotificationResult{Outcome: identity.CommitOutcomeCommitted, Record: record, Notified: true}, n} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("notification implicitly serialized")
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			text := fmt.Sprintf(format, value)
			for _, sensitive := range []string{string(record.CommandID), string(record.Source), string(record.Target)} {
				if strings.Contains(text, sensitive) {
					t.Fatal("notification diagnostics disclosed mapping")
				}
			}
		}
	}
}
