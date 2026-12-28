package valkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

func TestRecoveryFenceFieldsRequireACanonicalMarker(t *testing.T) {
	plan := scriptPlan(t, "fence-fields", 9)
	valid := recoveryMarker(plan, "1", strings.Repeat("a", 32), 1234567)
	if _, ok := recoveryFenceFields(valid, plan.epoch); !ok {
		t.Fatal("a canonical recovery marker was refused")
	}
	for name, marker := range map[string]string{
		"zero generation":        recoveryMarker(plan, "0", strings.Repeat("a", 32), 1234567),
		"padded generation":      recoveryMarker(plan, "01", strings.Repeat("a", 32), 1234567),
		"non-numeric generation": recoveryMarker(plan, "x", strings.Repeat("a", 32), 1234567),
		"zero expiry":            recoveryMarker(plan, "1", strings.Repeat("a", 32), 0),
		"oversized":              valid + strings.Repeat("x", 128),
	} {
		if _, ok := recoveryFenceFields(marker, plan.epoch); ok {
			t.Fatal("a malformed recovery marker was accepted", name)
		}
	}
}

func TestConfirmNoncommitRefusesAMalformedMarkerBeforeIO(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return "-ERR unused\r\n" })
	plan := scriptPlan(t, "noncommit-refusal", 9)
	if err := transport.confirmNoncommit(context.Background(), plan, "replaying|bad"); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("a malformed noncommit marker was sent", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.dials != 0 {
		t.Fatal("a refused noncommit dialled the endpoint", fixture.dials)
	}
}

func TestMutationReplyRefusesOversizedAndUnknownReplies(t *testing.T) {
	_, _, c := commandFixture(t, 9)
	command := prepareFixture(t, c, "reply-tenant", "reply-attempt", "192.0.2.1")
	fingerprint := command.Bindings().Fingerprint
	for name, reply := range map[string][]string{
		"oversized field": {"committed", fingerprint, strings.Repeat("1", 129)},
		"unknown kind":    {"maybe", fingerprint},
	} {
		result, err := decodeMutationReply(command, reply)
		outcome, _, _ := result.Declaration(command)
		if !errors.Is(err, ErrOutcomeUnknown) || outcome != risk.CounterUnknown {
			t.Fatal("an unusable mutation reply was decoded", name, err)
		}
	}
}

func TestOwnedRecoveryRefusesWorkWithoutAContextOrTransport(t *testing.T) {
	f := newConfirmationFixture(t, 0)
	owner := VelocityRecovery{state: &f.owner}
	var missing context.Context
	if _, err := owner.Restore(missing, f.lease, risk.VelocityHistory{}); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("restore accepted a nil context", err)
	}
	if _, err := owner.Publish(missing, f.lease, f.closure); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("publish accepted a nil context", err)
	}
	if err := f.owner.confirmMarker(missing, f.lease, f.closure, f.publication, risk.VelocityConfirmation{}); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("confirmation accepted a nil context", err)
	}
	if _, err := owner.RecoverPendingCounter(missing, velocity.Journal{}, risk.CounterCommand{}); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("pending recovery accepted a nil context", err)
	}
	detached := f.owner
	detached.transport = nil
	for name, err := range map[string]error{
		"restore": func() error {
			_, err := detached.restore(context.Background(), f.lease, risk.VelocityHistory{})
			return err
		}(),
		"publish": func() error { _, err := detached.publish(context.Background(), f.lease, f.closure); return err }(),
	} {
		if !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
			t.Fatal("a transportless owner did work", name, err)
		}
	}
	if rendered := fmt.Sprintf("%v", f.owner); !strings.Contains(rendered, "(redacted)") {
		t.Fatal("an owned recovery was formatted", rendered)
	}
	if data, err := json.Marshal(f.owner); !errors.Is(err, risk.ErrSensitiveSerialization) || data != nil {
		t.Fatal("an owned recovery was JSON encoded", err)
	}
	if data, err := f.owner.MarshalText(); !errors.Is(err, risk.ErrSensitiveSerialization) || data != nil {
		t.Fatal("an owned recovery was text encoded", err)
	}
	// With a usable context the public wrapper reaches the probe, which the
	// fixture's standalone primary passes.
	if err := owner.CheckTopology(context.Background()); err != nil {
		t.Fatal("a live owner's readiness check failed against a healthy primary", err)
	}
}

// A profile check after the native effect that fails because the caller's
// context ended reports that cancellation, not a topology fault. The fixture
// cancels before answering, so the outcome does not depend on timing.
func TestPostEffectProfileFailureReportsTheCallersCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"done", "effect"}) })
	var profiles int
	fixture.mu.Lock()
	fixture.profileReply = func() string {
		profiles++
		if profiles > 1 {
			cancel()
			return nativeArray([]string{"unavailable", ""})
		}
		return nativeArray([]string{strings.Repeat("b", 40), "0"})
	}
	fixture.mu.Unlock()
	values, err := transport.executeScript(ctx, "return {'done','effect'}", []string{"irv2:{tenant}:probe"}, nil)
	if !errors.Is(err, context.Canceled) || len(values) != 2 || values[0] != "done" {
		t.Fatal("a post-effect profile failure lost the effect or the caller's cancellation", values, err)
	}
}

// A recorded receipt is only a complete committed reply carrying the
// recorded fingerprint; every other reply is no receipt.
func TestRecordedReceiptIsOnlyACompleteCommit(t *testing.T) {
	_, _, c := commandFixture(t, 9)
	b := prepareFixture(t, c, "reply-tenant", "reply-attempt", "192.0.2.1").Bindings()
	complete := []string{"committed", b.Fingerprint, "1000000"}
	for _, target := range b.Targets {
		complete = append(complete, string(target.Dimension), "1", "1000000", fmt.Sprint(1000000+b.Window.Microseconds()))
	}
	if snapshot, ok := decodeRecordedReceipt(b, complete); !ok || len(snapshot) != len(b.Targets) {
		t.Fatal("a complete committed receipt was refused")
	}
	oversized := append([]string(nil), complete...)
	oversized[3] = strings.Repeat("t", 129)
	for name, reply := range map[string][]string{
		"oversized field":     oversized,
		"foreign fingerprint": append([]string{"committed", strings.Repeat("c", 64)}, complete[2:]...),
		"pending":             append([]string{"pending"}, complete[1:]...),
		"truncated":           complete[:len(complete)-1],
	} {
		if _, ok := decodeRecordedReceipt(b, reply); ok {
			t.Fatal("an incomplete or foreign reply was read as a receipt", name)
		}
	}
	if _, ok := decodeRecordedReceipt(risk.CounterBinding{}, complete); ok {
		t.Fatal("a receipt was read for a binding with no targets")
	}
}
