package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func otpReplacementPrimaryFixture(t *testing.T) (*PasswordActiveTOTPPrimarySource, mfa.OtpSendRequest, mfa.OtpVerifyRequest, identity.CommandBinding, []byte, time.Time) {
	t.Helper()
	guard, input := mfaActionSessionFixture(t)
	binding, _ := input.Command.Feature()
	bearer, _ := input.Command.SessionToken()
	source := &PasswordActiveTOTPPrimarySource{sessions: &session.SessionService{}, guard: guard, config: PasswordActiveTOTPPrimaryConfig{
		Session:  SessionServiceConfig{Repository: guard.config, Profile: guard.profile, Validation: session.ServiceConfig{LookupKeys: []session.DigestKey{input.LookupKey}}},
		CSRFKeys: []session.CSRFKey{input.CSRFKey},
	}}
	original := &passwordActiveTOTPPrimary{source: source, original: input.Original, until: input.ValidUntil}
	wire, err := original.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(binding.Binding.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(binding.Binding.UserID)}, Action: "identity.mfa.otp-send", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.Binding.UserID)}}}
	key, err := identity.NewIdempotencyKey([]byte("replacement-send-primary-custody"))
	if err != nil {
		t.Fatal(err)
	}
	custody := &mfa.OTPEnrollmentContext{Session: bearer, CSRFToken: input.CSRFToken}
	send := mfa.OtpSendRequest{TenantID: binding.Binding.TenantID, FactorID: mfa.FactorID(binding.Binding.RecordID), Channel: delivery.ChannelEmail, IdempotencyKey: key, Caller: caller, Origin: "https://identity.example.test", Network: "192.0.2.1", Enrollment: custody}
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.mfa.otp-verify"
	verify := mfa.OtpVerifyRequest{TenantID: send.TenantID, CommandID: binding.Binding.CommandID, FactorID: send.FactorID, Code: code, Caller: caller, Origin: send.Origin, Network: send.Network, Enrollment: custody}
	if send.Validate() != nil || verify.Validate() != nil {
		t.Fatal("invalid replacement primary fixture")
	}
	return source, send, verify, binding.Binding, wire, input.ValidUntil
}

func TestOTPReplacementPrimaryRestoresExactOperationAndOriginalDeadline(t *testing.T) {
	source, send, verify, binding, wire, originalUntil := otpReplacementPrimaryFixture(t)
	ceiling := originalUntil.Add(time.Minute)
	for _, operation := range []struct{ id, schema string }{{"identity.mfa.otp-send", "mfa-otp-send"}, {"identity.mfa.otp-verify", "mfa-otp-enrollment-confirm"}} {
		t.Run(operation.id, func(t *testing.T) {
			var primary mfapg.TOTPReplacementPrimary
			var err error
			if operation.id == "identity.mfa.otp-send" {
				primary, err = source.RestoreReplacementForOTPSend(t.Context(), send, binding.CommandID, wire, ceiling)
			} else {
				primary, err = source.RestoreReplacementForOTPConfirmation(t.Context(), verify, wire, ceiling)
			}
			if err != nil {
				t.Fatal("exact replacement cannot restore original custody", err)
			}
			until, err := primary.OriginalDeadline()
			if err != nil || !until.Equal(originalUntil) {
				t.Fatal("replacement renewed original observation", err)
			}
			owned := primary.(*passwordActiveTOTPPrimary)
			got, err := owned.Snapshot()
			if err != nil || !bytes.Equal(got, wire) {
				t.Fatal("replacement reconstructed original snapshot", err)
			}
			if _, err := primary.Deadline(); err == nil {
				t.Fatal("restoration supplied current authority without native read")
			}
			binding.OperationID, binding.SchemaID = operation.id, operation.schema
			command, err := primary.Command(binding, nil)
			if err != nil {
				t.Fatal("exact replacement command rejected", err)
			}
			input, err := owned.keys()
			if err != nil {
				t.Fatal(err)
			}
			input.Command = command
			if source.guard.originalInput(input) == nil {
				t.Fatal("replacement schema broadened ordinary session admission")
			}
			if _, err := source.guard.admission(input.Original, binding); err == nil {
				t.Fatal("replacement schema broadened ordinary authority mapping")
			}
			observation := &session.GetResult{}
			if err := source.guard.originalInputWithObservation(input, observation); err != nil {
				t.Fatal("replacement continuation lost exact original custody", err)
			}
			if _, err := source.guard.admissionWithObservation(input.Original, binding, observation); err != nil {
				t.Fatal("replacement continuation lost native primary mapping", err)
			}
			foreignActor := binding
			foreignActor.ActorID = "other"
			if _, err := source.guard.admissionWithObservation(input.Original, foreignActor, observation); err == nil {
				t.Fatal("replacement borrowed another actor's primary mapping")
			}
			if err := primary.Admit(t.Context(), kernel.Work{}, nil, command); err == nil {
				t.Fatal("restored metadata granted authority without native Work")
			}
			ordinary := *owned
			ordinary.continuation = false
			if _, err := ordinary.Command(binding, nil); err == nil {
				t.Fatal("ordinary current session gained OTP enrollment authority")
			}
			for _, sibling := range []struct{ id, schema string }{{"identity.mfa.otp-send", "mfa-otp-step-up-send"}, {"identity.mfa.otp-verify", "mfa-otp-step-up"}, {"identity.mfa.totp-verify", "mfa-totp-enrollment-confirm"}, {operation.id, "arbitrary"}} {
				foreign := binding
				foreign.OperationID, foreign.SchemaID = sibling.id, sibling.schema
				if _, err := primary.Command(foreign, nil); err == nil {
					t.Fatal("replacement borrowed sibling command", sibling.schema)
				}
			}
		})
	}
}

func TestOTPReplacementPrimaryRejectsForeignCustodyAndRequestVariants(t *testing.T) {
	source, send, verify, binding, wire, until := otpReplacementPrimaryFixture(t)
	for _, mutation := range []string{"nil-context", "canceled", "no-source", "empty-wire", "oversized-wire", "enable-snapshot", "zero-ceiling", "wrong-token", "wrong-csrf", "foreign-tenant", "foreign-user", "wrong-action", "no-enrollment", "step-up", "invalid-command"} {
		t.Run(mutation, func(t *testing.T) {
			s, r, v, sealed, ceiling, command := source, send, verify, wire, until, binding.CommandID
			ctx := t.Context()
			r.Enrollment = &mfa.OTPEnrollmentContext{Session: send.Enrollment.Session, CSRFToken: send.Enrollment.CSRFToken}
			v.Enrollment = r.Enrollment
			switch mutation {
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "no-source":
				s = nil
			case "empty-wire":
				sealed = nil
			case "oversized-wire":
				sealed = make([]byte, 32769)
			case "enable-snapshot":
				sealed = []byte(`{"Schema":1,"Original":{}}`)
			case "zero-ceiling":
				ceiling = time.Time{}
			case "wrong-token":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				text, err := token.Reveal()
				if err != nil {
					t.Fatal(err)
				}
				r.Enrollment.Session = bearerauth.NewBearerCredential(text)
			case "wrong-csrf":
				r.Enrollment.CSRFToken, _ = session.NewCSRFToken()
			case "foreign-tenant":
				r.TenantID, v.TenantID = "other", "other"
				r.Caller.Request.Tenant, v.Caller.Request.Tenant = "other", "other"
			case "foreign-user":
				r.Caller.Request.Subject.ID, v.Caller.Request.Subject.ID = "other", "other"
				r.Caller.Request.Resource.ID, v.Caller.Request.Resource.ID = "other", "other"
			case "wrong-action":
				r.Caller.Request.Action, v.Caller.Request.Action = "identity.mfa.disable", "identity.mfa.disable"
			case "no-enrollment":
				r.Enrollment, v.Enrollment = nil, nil
			case "step-up":
				r.StepUp, v.StepUp = &mfa.OTPAuthenticatedStepUp{}, &mfa.OTPAuthenticatedStepUp{}
			case "invalid-command":
				command, v.CommandID = "bad", "bad"
			}
			if got, err := s.RestoreReplacementForOTPSend(ctx, r, command, sealed, ceiling); err == nil || got != nil {
				t.Fatal("invalid send restored replacement custody")
			} else if mutation == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("send cancellation lost", err)
			}
			if got, err := s.RestoreReplacementForOTPConfirmation(ctx, v, sealed, ceiling); err == nil || got != nil {
				t.Fatal("invalid confirmation restored replacement custody")
			} else if mutation == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("confirmation cancellation lost", err)
			}
		})
	}
}

func TestOTPReplacementPrimaryDoesNotAdmitRememberedDeviceCustody(t *testing.T) {
	_, send, verify, _, _, _ := otpReplacementPrimaryFixture(t)
	remembered, _ := trustedDeviceSelfRevokePrimaryFixture(t)
	remembered.source.sessions = &session.SessionService{}
	wire, err := remembered.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := remembered.original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	custody := &mfa.OTPEnrollmentContext{Session: remembered.request.Session, CSRFToken: remembered.request.CSRFToken}
	send.TenantID, verify.TenantID = spec.TenantID, spec.TenantID
	send.Enrollment, verify.Enrollment = custody, custody
	send.Caller.Request.Tenant, verify.Caller.Request.Tenant = authorization.TenantID(spec.TenantID), authorization.TenantID(spec.TenantID)
	send.Caller.Request.Subject.ID, verify.Caller.Request.Subject.ID = authorization.SubjectID(spec.UserID), authorization.SubjectID(spec.UserID)
	send.Caller.Request.Resource.ID, verify.Caller.Request.Resource.ID = authorization.ResourceID(spec.UserID), authorization.ResourceID(spec.UserID)
	if send.Validate() != nil || verify.Validate() != nil {
		t.Fatal("invalid remembered replacement fixture")
	}
	if got, err := remembered.source.RestoreReplacementForOTPSend(t.Context(), send, verify.CommandID, wire, remembered.until); err == nil || got != nil {
		t.Fatal("remembered-device self-revocation selection authorized OTP replacement send")
	}
	if got, err := remembered.source.RestoreReplacementForOTPConfirmation(t.Context(), verify, wire, remembered.until); err == nil || got != nil {
		t.Fatal("remembered-device self-revocation selection authorized OTP replacement confirmation")
	}
}
