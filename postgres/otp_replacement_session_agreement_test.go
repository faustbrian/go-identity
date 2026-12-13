package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

type replacementAgreementFeature struct{ scopeFeatureParticipant }

func (*replacementAgreementFeature) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}

type replacementAgreementFixture struct {
	w       Work
	h       OTPApplyWork
	owner   *otpExecutionProbe
	feature *replacementAgreementFeature
	command identity.Command
	source  OTPReplacementSessionSource
	result  [32]byte
}

// This exercises coordinator-owned invocation custody only. The native MFA and
// session suites must prove private participant selection, real active-source
// admission, disposition persistence/readback and current authority/deadlines.
func newReplacementAgreementFixture(t *testing.T) replacementAgreementFixture {
	t.Helper()
	spec := featureCodecSpec()
	spec.Binding.OperationID, spec.Binding.SchemaID = "identity.mfa.otp-verify", "mfa-otp-enrollment-confirm"
	spec.Binding.RecordID = "AgAAAAAAAAAAAAAAAAAAAA"
	spec.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: spec.Binding.OperationID, SchemaID: spec.Binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Fields = []identity.FeatureField{
		{Name: "factor.parent-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AwAAAAAAAAAAAAAAAAAAAA"}},
		{Name: "factor.parent-purpose", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "identity.mfa.factor-update"}},
		{Name: "factor.otp.channel", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "email"}},
	}
	code, _ := auth.NewOneTimeCode("123456")
	token := bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	command, err := identity.NewFeatureOneTimeCodeSessionCommand(spec, code, token)
	if err != nil {
		t.Fatal(err)
	}
	feature := &replacementAgreementFeature{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}
	owner := &otpExecutionProbe{}
	registry, err := NewContributorRegistry([]Contributor{feature, owner})
	if err != nil {
		t.Fatal(err)
	}
	c := &Coordinator{registry: registry}
	_, plan := otpPlanFixture(t)
	life := &LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 2, AfterVersion: 3}
	frozen := &admittedKernelPlan{registry: registry.state, binding: spec.Binding, feature: &FeatureRegistration{Contributor: feature.Descriptor(), Operation: spec.Operation}, fingerprint: [32]byte{1}, otp: plan.OTP, lifecycle: life, contributors: registry.state.entries}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	w := Work{state: &workState{ctx: ctx, cancel: cancel, binding: spec.Binding, generation: 3, registry: registry.state, feature: frozen.feature, lifecycle: &workLifecycle{plan: *life}, featureAttempted: true}}
	w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{coordinator: c, plan: frozen, journal: journalReservation{generation: 3}}}
	h := OTPApplyWork{state: &otpExecutionState{reservation: otpReservationState{coordinator: c, work: w, plan: frozen, command: command, owner: owner, active: true}, phase: otpCheck}}
	return replacementAgreementFixture{w, h, owner, feature, command, OTPReplacementSessionSource{SessionID: "source", SessionVersion: 5, RecordDigest: [32]byte{7}}, [32]byte{9}}
}

func (f replacementAgreementFixture) applying() {
	f.w.state.otpCommand = &f.command
	f.w.state.featureApplying = true
	f.w.state.featureInvocation = f.feature
	f.w.state.featureApplyCommand = &f.command
}

func (f replacementAgreementFixture) completed() {
	f.w.state.featureApplying = false
	f.w.state.featureInvocation = nil
	f.w.state.featureApplyCommand = nil
	f.w.state.featureReceipt = &identity.FeatureReceipt{Operation: f.w.state.feature.Operation}
}

func (f replacementAgreementFixture) record(t *testing.T) {
	t.Helper()
	if err := f.h.AdmitOTPReplacementSession(context.Background(), f.owner, f.source); err != nil {
		t.Fatal(err)
	}
	f.applying()
	if err := f.w.RecordOTPReplacementSessionDisposition(context.Background(), f.feature, f.command, f.source, f.result); err != nil {
		t.Fatal(err)
	}
	f.completed()
}

func TestOTPReplacementSessionAgreementPreservesExactSourceAcrossPhases(t *testing.T) {
	f := newReplacementAgreementFixture(t)
	phase, evidence, err := f.h.OTPReplacementSessionDisposition(context.Background(), f.owner, f.source)
	if err != nil || phase != OTPReplacementSessionInitialActiveRequired || f.w.state.otpReplacementSession != nil {
		t.Fatal("initial classification claimed or staged active-session admission", err)
	}
	if _, _, err := evidence.Bindings(f.w.state.binding, f.source); err == nil {
		t.Fatal("initial classification produced terminal evidence")
	}
	f.record(t)
	phase, evidence, err = f.h.OTPReplacementSessionDisposition(context.Background(), f.owner, f.source)
	if err != nil || phase != OTPReplacementSessionSameWorkDisposed {
		t.Fatal("terminal OTP check lost deliberate same-Work disposition", err)
	}
	life, result, err := evidence.Bindings(f.w.state.binding, f.source)
	if err != nil || life != f.w.state.lifecycle.plan || result != f.result {
		t.Fatal("terminal evidence did not expose actual native lifecycle/result", err)
	}
	final := OTPFinalizeWork{state: &otpExecutionState{reservation: f.h.state.reservation, phase: otpFinalize}}
	f.h.state.reservation.active = false
	if _, _, err := evidence.Bindings(f.w.state.binding, f.source); err == nil || f.w.state.failed != nil {
		t.Fatal("returned check evidence revived or poisoned finalization")
	}
	evidence, err = final.RequireOTPReplacementSessionDisposition(context.Background(), f.owner, f.source)
	if err != nil {
		t.Fatal("terminal finalization lost deliberate same-Work disposition", err)
	}
	life, result, err = evidence.Bindings(f.w.state.binding, f.source)
	if err != nil || life != f.w.state.lifecycle.plan || result != f.result {
		t.Fatal("finalization evidence lost actual native lifecycle/result", err)
	}
	f.w.state.featureCommitting, f.w.state.featureInvocation, f.w.state.featureCommitCommand = true, f.feature, &f.command
	if err := f.w.RequireOTPReplacementSessionDisposition(context.Background(), f.feature, f.command, f.source, f.result); err != nil {
		t.Fatal("native final readback equality denied", err)
	}
	if f.w.state.sqlStarted {
		t.Fatal("agreement introduced IO instead of native owner admission")
	}
}

func TestOTPReplacementSessionAgreementRejectsForeignAndIncompleteTerminal(t *testing.T) {
	for _, phase := range []string{"check", "finalize"} {
		for _, mode := range []string{"missing", "no-disposition", "other-work", "other-source", "other-version", "other-record", "other-owner", "plan-copy", "other-command", "generation", "journal-generation", "not-complete", "wrong-receipt", "feature-invoking", "cursor", "nil-context", "cancelled", "returned", "closed"} {
			t.Run(phase+"/"+mode, func(t *testing.T) {
				f := newReplacementAgreementFixture(t)
				if mode == "no-disposition" {
					if err := f.h.AdmitOTPReplacementSession(context.Background(), f.owner, f.source); err != nil {
						t.Fatal(err)
					}
					f.w.state.otpCommand = &f.command
					f.completed()
				} else if mode != "missing" {
					f.record(t)
				} else {
					f.w.state.otpCommand = &f.command
					f.completed()
				}
				owner, source, ctx := OTPReservationContributor(f.owner), f.source, context.Background()
				s := &otpExecutionState{reservation: f.h.state.reservation, phase: otpCheck}
				switch mode {
				case "other-work":
					copy := *f.w.state
					s.reservation.work = Work{state: &copy}
					s.reservation.work.state.execution = f.w.state.execution
				case "other-source":
					source.SessionID += "-foreign"
				case "other-version":
					source.SessionVersion++
				case "other-record":
					source.RecordDigest[0]++
				case "other-owner":
					owner = &otpExecutionProbe{}
				case "plan-copy":
					copy := *s.reservation.plan
					s.reservation.plan = &copy
				case "other-command":
					spec, _ := f.command.Feature()
					s.reservation.command = codeCodecCommand(t, spec, "123456")
				case "generation":
					f.w.state.generation++
				case "journal-generation":
					f.w.state.execution.reservation.journal.generation++
				case "not-complete":
					f.w.state.featureReceipt = nil
				case "wrong-receipt":
					f.w.state.featureReceipt.Operation.SchemaID = "foreign"
				case "feature-invoking":
					f.w.state.featureInvocation = f.feature
				case "cursor":
					f.w.state.rows = &WorkRows{}
				case "nil-context":
					ctx = nil
				case "cancelled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				case "returned":
					s.reservation.active = false
				case "closed":
					f.w.state.closed = true
				}
				var err error
				if phase == "check" {
					_, _, err = (OTPApplyWork{state: s}).OTPReplacementSessionDisposition(ctx, owner, source)
				} else {
					s.phase = otpFinalize
					_, err = (OTPFinalizeWork{state: s}).RequireOTPReplacementSessionDisposition(ctx, owner, source)
				}
				f.w.state.rows = nil
				if err == nil {
					t.Fatal("incomplete or foreign agreement admitted")
				}
				if mode == "returned" && f.w.state.failed != nil {
					t.Fatal("returned handle poisoned a later invocation")
				}
			})
		}
	}
}

func TestOTPReplacementSessionAgreementClassificationRejectsMiddlePhases(t *testing.T) {
	for _, mode := range []string{"feature-invoking", "after-first-check", "committing", "no-attempt", "open-cursor", "no-otp-owner", "changed-source", "wrong-callback-phase", "returned", "zero"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementAgreementFixture(t)
			owner, source, handle := OTPReservationContributor(f.owner), f.source, f.h
			switch mode {
			case "feature-invoking":
				f.applying()
			case "after-first-check":
				f.w.state.otpCommand = &f.command
			case "committing":
				f.w.state.featureCommitting = true
			case "no-attempt":
				f.w.state.featureAttempted = false
			case "open-cursor":
				f.w.state.rows = &WorkRows{}
			case "no-otp-owner":
				owner = nil
			case "changed-source":
				if err := handle.AdmitOTPReplacementSession(context.Background(), owner, source); err != nil {
					t.Fatal(err)
				}
				source.RecordDigest[0]++
			case "wrong-callback-phase":
				handle.state.phase = otpFinalize
			case "returned":
				handle.state.reservation.active = false
			case "zero":
				handle = OTPApplyWork{}
			}
			phase, evidence, err := handle.OTPReplacementSessionDisposition(context.Background(), owner, source)
			f.w.state.rows = nil
			if err == nil || phase != 0 {
				t.Fatal("middle, returned or foreign state classified as an authorized path")
			}
			if _, _, err := evidence.Bindings(f.w.state.binding, source); err == nil {
				t.Fatal("denied phase emitted usable terminal evidence")
			}
			if (mode == "returned" || mode == "wrong-callback-phase" || mode == "zero") && f.w.state.failed != nil {
				t.Fatal("inactive callback poisoned a later invocation")
			}
		})
	}
}

func TestOTPReplacementSessionAgreementEvidenceRequiresLiveOriginalBinding(t *testing.T) {
	for _, callback := range []string{"check", "finalize"} {
		for _, mode := range []string{"zero", "binding", "source", "returned", "wrong-phase", "expired", "different-work", "different-agreement", "copy-result"} {
			t.Run(callback+"/"+mode, func(t *testing.T) {
				f := newReplacementAgreementFixture(t)
				f.record(t)
				s := &otpExecutionState{reservation: f.h.state.reservation, phase: otpCheck}
				var evidence OTPReplacementSessionEvidence
				var err error
				if callback == "check" {
					_, evidence, err = (OTPApplyWork{state: s}).OTPReplacementSessionDisposition(context.Background(), f.owner, f.source)
				} else {
					s.phase = otpFinalize
					evidence, err = (OTPFinalizeWork{state: s}).RequireOTPReplacementSessionDisposition(context.Background(), f.owner, f.source)
				}
				if err != nil {
					t.Fatal(err)
				}
				binding, source := f.w.state.binding, f.source
				switch mode {
				case "zero":
					evidence = OTPReplacementSessionEvidence{}
				case "binding":
					binding.CommandID = "BAAAAAAAAAAAAAAAAAAAAA"
				case "source":
					source.RecordDigest[0]++
				case "returned":
					s.reservation.active = false
				case "wrong-phase":
					s.phase = otpRelease
				case "expired":
					f.w.state.cancel()
				case "different-work":
					copy := *f.w.state
					s.reservation.work = Work{state: &copy}
				case "different-agreement":
					copy := *f.w.state.otpReplacementSession
					f.w.state.otpReplacementSession = &copy
				case "copy-result":
					life, result, err := evidence.Bindings(binding, source)
					if err != nil {
						t.Fatal(err)
					}
					life.EventType = "foreign"
					result[0]++
				}
				life, result, err := evidence.Bindings(binding, source)
				if mode == "copy-result" {
					if err != nil || life != f.w.state.lifecycle.plan || result != f.result {
						t.Fatal("borrowed result mutated private evidence", err)
					}
					return
				}
				if err == nil || life != (LifecyclePlan{}) || result != ([32]byte{}) {
					t.Fatal("foreign or expired evidence disclosed lifecycle/result")
				}
				if (mode == "returned" || mode == "wrong-phase") && f.w.state.failed != nil {
					t.Fatal("returned evidence poisoned a later callback")
				}
			})
		}
	}
}

func TestOTPReplacementSessionAgreementEvidenceIsRedacted(t *testing.T) {
	f := newReplacementAgreementFixture(t)
	f.record(t)
	_, evidence, err := f.h.OTPReplacementSessionDisposition(context.Background(), f.owner, f.source)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{evidence, f.source} {
		if _, err := json.Marshal(value); err == nil || !strings.Contains(fmt.Sprintf("%#v", value), "redacted") {
			t.Fatal("private session agreement evidence exported")
		}
	}
}

func TestOTPReplacementSessionAgreementRejectsBorrowedFeatureInstance(t *testing.T) {
	for _, mode := range []string{"same-descriptor", "missing-initial", "no-apply", "command-copy", "source-mismatch", "zero-result", "duplicate", "final-only"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementAgreementFixture(t)
			if mode != "missing-initial" {
				if err := f.h.AdmitOTPReplacementSession(context.Background(), f.owner, f.source); err != nil {
					t.Fatal(err)
				}
			}
			f.applying()
			owner, command, source, result := FeatureExecutionContributor(f.feature), f.command, f.source, f.result
			switch mode {
			case "same-descriptor":
				owner = &replacementAgreementFeature{f.feature.scopeFeatureParticipant}
			case "no-apply":
				f.w.state.featureApplying = false
			case "command-copy":
				spec, _ := command.Feature()
				command = codeCodecCommand(t, spec, "123456")
			case "source-mismatch":
				source.RecordDigest[0]++
			case "zero-result":
				result = [32]byte{}
			case "duplicate":
				if err := f.w.RecordOTPReplacementSessionDisposition(context.Background(), owner, command, source, result); err != nil {
					t.Fatal(err)
				}
			case "final-only":
				f.w.state.featureApplying = false
				f.w.state.featureCommitting = true
				f.w.state.featureCommitCommand = &f.command
			}
			if err := f.w.RecordOTPReplacementSessionDisposition(context.Background(), owner, command, source, result); err == nil || f.w.state.failed == nil {
				t.Fatal("borrowed or out-of-phase feature recorded disposition without poisoning Work")
			}
		})
	}
}

func TestOTPReplacementSessionAgreementDoesNotAdoptLateAdmission(t *testing.T) {
	for _, mode := range []string{"late", "during-apply", "changed-source", "ordinary-operation", "zero-source", "nil-owner", "open-cursor"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementAgreementFixture(t)
			owner, source := OTPReservationContributor(f.owner), f.source
			switch mode {
			case "late":
				f.completed()
			case "during-apply":
				f.applying()
			case "changed-source":
				if err := f.h.AdmitOTPReplacementSession(context.Background(), owner, source); err != nil {
					t.Fatal(err)
				}
				source.RecordDigest[0]++
			case "ordinary-operation":
				f.w.state.execution.reservation.plan.feature.Operation.SchemaID = "ordinary"
			case "zero-source":
				source = OTPReplacementSessionSource{}
			case "nil-owner":
				owner = nil
			case "open-cursor":
				f.w.state.rows = &WorkRows{}
			}
			if err := f.h.AdmitOTPReplacementSession(context.Background(), owner, source); err == nil || f.w.state.failed == nil {
				t.Fatal("late, malformed or different initial custody was adopted")
			}
			f.w.state.rows = nil
		})
	}
}

func TestOTPReplacementSessionAgreementRequiresExactFinalReadback(t *testing.T) {
	for _, mode := range []string{"other-result", "other-source", "same-descriptor", "command-copy", "not-committing", "missing-receipt", "expired-work"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplacementAgreementFixture(t)
			f.record(t)
			f.w.state.featureCommitting, f.w.state.featureInvocation, f.w.state.featureCommitCommand = true, f.feature, &f.command
			owner, command, source, result := FeatureExecutionContributor(f.feature), f.command, f.source, f.result
			switch mode {
			case "other-result":
				result[0]++
			case "other-source":
				source.RecordDigest[0]++
			case "same-descriptor":
				owner = &replacementAgreementFeature{f.feature.scopeFeatureParticipant}
			case "command-copy":
				spec, _ := command.Feature()
				command = codeCodecCommand(t, spec, "123456")
			case "not-committing":
				f.w.state.featureCommitting = false
			case "missing-receipt":
				f.w.state.featureReceipt = nil
			case "expired-work":
				f.w.state.cancel()
			}
			if err := f.w.RequireOTPReplacementSessionDisposition(context.Background(), owner, command, source, result); err == nil || f.w.state.failed == nil {
				t.Fatal("mismatched disposition readback or returned feature remained eligible")
			}
		})
	}
}
