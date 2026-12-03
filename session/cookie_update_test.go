package session_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type protectedUpdateExecutor struct{ updateExecutor }

func (*protectedUpdateExecutor) CookieUpdateConfigured() bool { return true }

type protectedUpdateFixture struct {
	update *session.CookieSessionUpdater
	exec   *protectedUpdateExecutor
	reader *session.SessionService
	clock  *mutableIssueClock
	caller session.GetResult
	input  session.UpdatePreparation
	proof  session.CSRFToken
	issued session.CSRFKey
}

func cookieUpdateFixture(t *testing.T, onClock ...func()) protectedUpdateFixture {
	t.Helper()
	reader, req, clock, observed, config, observation := validationFixture(t)
	if len(onClock) > 0 {
		config.Clock = validationClock(func() time.Time {
			onClock[0]()
			return clock.now
		})
		var err error
		reader, err = session.NewSessionService(observation, config)
		if err != nil {
			t.Fatal(err)
		}
	}
	source, _ := observed.Session.Bindings()
	keys := make([]session.CSRFKey, 2)
	for i, m := range []string{"a", "b"} {
		var err error
		keys[i], err = session.NewCSRFKey(uint32(i+1), []byte(strings.Repeat(m, 32)))
		if err != nil {
			t.Fatal(err)
		}
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	oldBinding := session.CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}
	state, err := proof.Digest(keys[0], oldBinding)
	if err != nil {
		t.Fatal(err)
	}
	observed.Session, err = session.NewSessionWithCSRF(source, state)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := reader.Get(t.Context(), req)
	if err != nil || !caller.Authenticated {
		t.Fatal("original cookie did not authenticate", err)
	}
	exec := &protectedUpdateExecutor{updateExecutor{
		execute: func(_ context.Context, r session.UpdateCommandRequest) (session.UpdateExecution, error) {
			provided, ok := r.CookieProof()
			if !ok || state.Check(oldBinding, provided, keys[0]) != nil {
				t.Fatal("executor did not receive the exact old synchronizer transiently")
			}
			wrong, err := session.NewCSRFKey(keys[1].Version(), []byte(strings.Repeat("d", 32)))
			if err != nil || !r.MatchesCookieUpdateKey(keys[1]) || r.MatchesCookieUpdateKey(keys[0]) || r.MatchesCookieUpdateKey(wrong) {
				t.Fatal("same successor key version substituted different key material")
			}
			return committedUpdate(r), nil
		},
		recover: func(_ context.Context, r session.UpdateCommandRequest) (identity.CommandResult, error) {
			return committedUpdate(r).Receipt, nil
		},
	}}
	cfg := session.UpdateConfig{PolicyID: "session-policy", PolicyVersion: 1, MaximumDuration: time.Second}
	base, err := session.NewSessionUpdater(reader, exec, cfg)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := session.NewSessionUpdater(reader, &exec.updateExecutor, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewCookieSessionUpdater(legacy, keys[1], keys); !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("a legacy non-CSRF executor was selectable", err)
	}
	update, err := session.NewCookieSessionUpdater(base, keys[1], keys)
	if err != nil {
		t.Fatal(err)
	}
	input := session.UpdatePreparation{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "update", SessionID: source.SessionID, ExpectedVersion: source.Version, DeviceLabel: "Work laptop"}
	return protectedUpdateFixture{update: update, exec: exec, reader: reader, clock: clock, caller: caller, input: input, proof: proof, issued: keys[1]}
}

func TestCookieLabelUpdateFinalClockCancellationDoesNotReleaseProof(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	acknowledged, checks := false, 0
	f := cookieUpdateFixture(t, func() {
		if acknowledged {
			checks++
			if checks == 2 {
				cancel()
			}
		}
	})
	p, err := f.update.Prepare(f.caller, f.input, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	f.exec.execute = func(_ context.Context, req session.UpdateCommandRequest) (session.UpdateExecution, error) {
		acknowledged = true
		return committedUpdate(req), nil
	}
	result, err := f.update.Update(ctx, p)
	var cancelled identity.CancelledError
	_, proofErr := result.Synchronizer()
	if !errors.As(err, &cancelled) || proofErr == nil || result.CommitOutcome != identity.CommitOutcomeCommitted ||
		result.Session != (session.Session{}) || result.Device != (session.Device{}) || !result.DeliveryValidUntil().IsZero() {
		t.Fatal("final-clock cancellation released protected delivery or lost known commitment", err)
	}
}

func TestCookieLabelUpdateRebindsOnlyTheSynchronizerAfterFreshCommit(t *testing.T) {
	f := cookieUpdateFixture(t)
	update, caller, input, old, currentKey := f.update, f.caller, f.input, f.proof, f.issued
	if _, err := update.Prepare(caller, input, session.CSRFToken{}); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("missing current proof was accepted", err)
	}
	wrong := input
	wrong.SessionID = "other"
	if _, err := update.Prepare(caller, wrong, old); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("a sibling session was selected", err)
	}
	prepared, err := update.Prepare(caller, input, old)
	if err != nil {
		t.Fatal(err)
	}
	result, err := update.Update(t.Context(), prepared)
	if err != nil || result.Device.Label != input.DeviceLabel || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Replayed || !result.DeliveryValidUntil().Equal(caller.ValidUntil()) {
		t.Fatal("exact fresh label commit did not retain original delivery custody", err)
	}
	newProof, err := result.Synchronizer()
	if err != nil {
		t.Fatal("fresh commit did not release its own proof", err)
	}
	bound, err := result.Session.CSRFState().Bindings()
	if err != nil || bound.Binding.SessionVersion != input.ExpectedVersion+1 || bound.KeyVersion != currentKey.Version() ||
		result.Session.CSRFState().Check(bound.Binding, newProof, currentKey) != nil || result.Session.CSRFState().Check(bound.Binding, old, currentKey) == nil {
		t.Fatal("successor did not bind a new distinct proof to the same incremented session")
	}
	before, _ := caller.Session.Bindings()
	after, _ := result.Session.Bindings()
	beforeVector, _ := before.Authority.Bindings()
	afterVector, _ := after.Authority.Bindings()
	before.Version++
	beforeVector.Session.Version++
	before.Authority, after.Authority = session.AuthoritySnapshot{}, session.AuthoritySnapshot{}
	if before != after || beforeVector != afterVector {
		t.Fatal("label update changed original credential, lifetime, or unrelated authority")
	}
	observed, err := update.Recover(t.Context(), prepared)
	if err != nil || observed.CommitOutcome != identity.CommitOutcomeCommitted || observed.Session != (session.Session{}) || observed.Device != (session.Device{}) {
		t.Fatal("recovery returned more than the historical outcome", err)
	}
	second, err := update.Update(t.Context(), prepared)
	if _, proofErr := second.Synchronizer(); err == nil || proofErr == nil {
		t.Fatal("an in-memory retry delivered synchronizer custody again")
	}
}

func TestCookieLabelUpdateStructuralReconstructionConfersNoMutationCustody(t *testing.T) {
	f := cookieUpdateFixture(t)
	original, _ := f.caller.Session.Bindings()
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: original.Version + 1}
	state, err := proof.Digest(f.issued, binding)
	if err != nil {
		t.Fatal(err)
	}
	command, err := session.NewUpdateCommandWithCSRF(updateBinding(original), f.caller.Session, f.input.DeviceLabel, state)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := f.reader.PrepareUpdate(f.caller, command); !errors.Is(err, session.ErrCSRFDenied) || !r.ValidUntil().IsZero() {
		t.Fatal("structural substitution acquired protected mutation custody", err)
	}
	binding.SessionID = "other"
	foreign, err := proof.Digest(f.issued, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewUpdateCommandWithCSRF(updateBinding(original), f.caller.Session, f.input.DeviceLabel, foreign); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("replacement digest was allowed for a foreign session", err)
	}
}

func TestCookieLabelUpdateWithholdsSynchronizerOnReplayOrLateResult(t *testing.T) {
	for _, mode := range []string{"replayed", "ancestor-cutoff", "lost-ack", "ambiguous", "denied-configured-key"} {
		t.Run(mode, func(t *testing.T) {
			f := cookieUpdateFixture(t)
			update, exec, clock, caller, input, old := f.update, f.exec, f.clock, f.caller, f.input, f.proof
			prepared, err := update.Prepare(caller, input, old)
			if err != nil {
				t.Fatal(err)
			}
			exec.execute = func(_ context.Context, req session.UpdateCommandRequest) (session.UpdateExecution, error) {
				out := committedUpdate(req)
				switch mode {
				case "denied-configured-key":
					return session.UpdateExecution{}, session.ErrCSRFDenied
				case "replayed":
					out.Replayed = true
				case "ancestor-cutoff":
					clock.now = caller.ValidUntil()
				case "lost-ack":
					out.Session, out.DeviceLabel = session.Session{}, ""
					return out, session.ErrUnavailable
				case "ambiguous":
					out.Receipt.Outcome = identity.CommitOutcomeUnknown
					out.Receipt.AuditEventID = ""
					out.Receipt.Feature.BeforeVersion, out.Receipt.Feature.AfterVersion = 0, 0
					out.Session, out.DeviceLabel = session.Session{}, ""
					return out, identity.UnknownCommitError{CommandID: input.CommandID}
				}
				return out, nil
			}
			result, err := update.Update(t.Context(), prepared)
			if _, proofErr := result.Synchronizer(); proofErr == nil || !result.DeliveryValidUntil().IsZero() || result.Session != (session.Session{}) || result.Device != (session.Device{}) {
				t.Fatal("nonfresh outcome disclosed proof or device metadata")
			}
			if mode == "denied-configured-key" {
				if !errors.Is(err, session.ErrCSRFDenied) || result.CommitOutcome != identity.CommitOutcomeInvalid {
					t.Fatal("pre-reservation synchronizer denial was not preserved", err)
				}
			} else if mode == "replayed" {
				if err != nil || !result.Replayed || result.CommitOutcome != identity.CommitOutcomeCommitted {
					t.Fatal("safe replay lost its known outcome", err)
				}
			} else if err == nil || result.CommitOutcome != identity.CommitOutcomeCommitted && mode != "ambiguous" {
				t.Fatal("failed response lost or fabricated commitment", err)
			}
		})
	}
}
