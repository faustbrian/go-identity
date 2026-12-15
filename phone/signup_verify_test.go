package phone_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
)

func signupVerifyRequest(t *testing.T) phone.SignupVerifyRequest {
	t.Helper()
	enrollment := enrollmentRequest(t)
	flow, err := otp.NewPreAuthSendFlow("AAAAAAAAAAAAAAAAAAAAAQ", enrollment.Session)
	if err != nil {
		t.Fatal(err)
	}
	send, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	caller := enrollment.Caller.Clone()
	caller.Request.Action = "identity.phone.verify"
	caller.Request.Subject.Kind, caller.Request.Subject.ID = authorization.SubjectServiceAccount, "phone-signup"
	return phone.SignupVerifyRequest{TenantID: enrollment.TenantID, Caller: caller, Flow: flow, SendCommandID: send, Code: code}
}

func signupVerifySourceRequest(r phone.SignupVerifyRequest) phone.SignupVerifySourceRequest {
	return phone.SignupVerifySourceRequest{TenantID: r.TenantID, Caller: r.Caller, Flow: r.Flow, SendCommandID: r.SendCommandID}
}

func TestPhoneSignupVerifyPortableRequestsRequireOriginalPublicScope(t *testing.T) {
	original := signupVerifyRequest(t)
	if err := original.Validate(); err != nil {
		t.Fatal("original signup submission rejected", err)
	}
	if err := signupVerifySourceRequest(original).Validate(); err != nil {
		t.Fatal("original code-free source selection rejected", err)
	}
	for name, mutate := range map[string]func(*phone.SignupVerifyRequest){
		"tenant":       func(r *phone.SignupVerifyRequest) { r.TenantID = "other-tenant" },
		"send":         func(r *phone.SignupVerifyRequest) { r.SendCommandID = "invalid" },
		"missing-flow": func(r *phone.SignupVerifyRequest) { r.Flow = otp.SendFlow{} },
		"signin":       func(r *phone.SignupVerifyRequest) { r.Caller.Request.Action = "identity.phone.signin" },
		"recovery":     func(r *phone.SignupVerifyRequest) { r.Caller.Request.Action = "identity.phone.verify.recover" },
		"self-user":    func(r *phone.SignupVerifyRequest) { r.Caller.Request.Subject.Kind = authorization.SubjectUser },
		"api-key":      func(r *phone.SignupVerifyRequest) { r.Caller.Request.Subject.Kind = authorization.SubjectAPIKey },
		"session": func(r *phone.SignupVerifyRequest) {
			var err error
			r.Flow, err = otp.NewSessionSendFlow("original-session", enrollmentRequest(t).Session)
			if err != nil {
				t.Fatal(err)
			}
		},
		"caller-payload": func(r *phone.SignupVerifyRequest) {
			r.Caller.Request.Subject.ID = authorization.SubjectID(strings.Repeat("a", 129))
		},
		"caller-groups": func(r *phone.SignupVerifyRequest) {
			r.Caller.Request.Subject.Groups = make([]authorization.SubjectID, 65)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			candidate.Caller = original.Caller.Clone()
			mutate(&candidate)
			if !errors.Is(candidate.Validate(), phone.ErrInvalidVerification) {
				t.Fatal("submission accepted mismatched signup scope")
			}
			if !errors.Is(signupVerifySourceRequest(candidate).Validate(), phone.ErrInvalidVerification) {
				t.Fatal("source lookup accepted mismatched signup scope")
			}
		})
	}
	if (phone.SignupVerifyRequest{}).Validate() == nil || (phone.SignupVerifySourceRequest{}).Validate() == nil {
		t.Fatal("zero request selected a signup flow")
	}
	// Code custody has no structural inspection accessor. The OTP attempt owner
	// validates it before metering, as for the existing verification contracts.
	original.Code = auth.OneTimeCode{}
	if err := original.Validate(); err != nil {
		t.Fatal("portable request invented code inspection", err)
	}
}

func signupVerifySourceBindings(t *testing.T) phone.SignupVerifySourceBindings {
	t.Helper()
	r := signupVerifyRequest(t)
	issued := time.Date(2026, 12, 15, 8, 0, 0, 123000, time.UTC)
	return phone.SignupVerifySourceBindings{TenantID: r.TenantID, PreAuthTransactionID: "AAAAAAAAAAAAAAAAAAAAAQ",
		SendCommandID: r.SendCommandID, ChallengeID: "original-phone-signup-sms", Purpose: otp.PurposePhoneVerification,
		Channel: otp.ChannelSMS, Signup: true, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}
}

func TestPhoneSignupVerifySourceConservesSeparateOriginalIdentitiesAndInstants(t *testing.T) {
	bindings := signupVerifySourceBindings(t)
	original := bindings
	original.IssuedAt = bindings.IssuedAt.In(time.FixedZone("source-offset", 3600))
	original.ExpiresAt = bindings.ExpiresAt.In(time.FixedZone("source-offset", 3600))
	source, err := phone.NewSignupVerifySource(original)
	if err != nil {
		t.Fatal(err)
	}
	original.TenantID, original.ChallengeID = "replacement", "replacement"
	got, err := source.Bindings()
	if err != nil || got != bindings || got.ChallengeID == string(got.SendCommandID) {
		t.Fatal("source lost original separate challenge, provenance or exact instants", err)
	}
	got.PreAuthTransactionID, got.ChallengeID = "AAAAAAAAAAAAAAAAAAAAAg", "replacement"
	if again, err := source.Bindings(); err != nil || again != bindings {
		t.Fatal("source projection mutated retained custody", err)
	}
	// Constructing an old structurally valid observation must not renew it or
	// assert that it remains current; admission uses the retained absolute times.
	if got.ExpiresAt.After(time.Date(2026, 12, 15, 8, 2, 0, 0, time.UTC)) {
		t.Fatal("source silently renewed its original expiry")
	}
}

func TestPhoneSignupVerifySourceRejectsMissingProvenanceAndInvalidOriginalScope(t *testing.T) {
	original := signupVerifySourceBindings(t)
	for name, mutate := range map[string]func(*phone.SignupVerifySourceBindings){
		"tenant":              func(b *phone.SignupVerifySourceBindings) { b.TenantID = "" },
		"oversized-tenant":    func(b *phone.SignupVerifySourceBindings) { b.TenantID = identity.TenantID(strings.Repeat("a", 129)) },
		"preauth":             func(b *phone.SignupVerifySourceBindings) { b.PreAuthTransactionID = "invalid" },
		"send":                func(b *phone.SignupVerifySourceBindings) { b.SendCommandID = "invalid" },
		"challenge":           func(b *phone.SignupVerifySourceBindings) { b.ChallengeID = "" },
		"oversized-challenge": func(b *phone.SignupVerifySourceBindings) { b.ChallengeID = strings.Repeat("a", 257) },
		"challenge-control":   func(b *phone.SignupVerifySourceBindings) { b.ChallengeID = "challenge\n" },
		"signup":              func(b *phone.SignupVerifySourceBindings) { b.Signup = false },
		"purpose":             func(b *phone.SignupVerifySourceBindings) { b.Purpose = otp.PurposeSignin },
		"channel":             func(b *phone.SignupVerifySourceBindings) { b.Channel = otp.ChannelEmail },
		"issued":              func(b *phone.SignupVerifySourceBindings) { b.IssuedAt = time.Time{} },
		"expiry":              func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = time.Time{} },
		"empty-window":        func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = b.IssuedAt },
		"backward-window":     func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = b.IssuedAt.Add(-time.Microsecond) },
		"issued-precision":    func(b *phone.SignupVerifySourceBindings) { b.IssuedAt = b.IssuedAt.Add(time.Nanosecond) },
		"expiry-precision":    func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = b.ExpiresAt.Add(time.Nanosecond) },
		"out-of-range":        func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			mutate(&candidate)
			if _, err := phone.NewSignupVerifySource(candidate); !errors.Is(err, phone.ErrInvalidVerification) {
				t.Fatal("source admitted invalid original custody", err)
			}
		})
	}
	if _, err := (phone.SignupVerifySource{}).Bindings(); !errors.Is(err, phone.ErrInvalidVerification) {
		t.Fatal("zero source projected custody", err)
	}
}

func TestPhoneSignupVerifyContractsRedactDiagnosticsAndDenyImplicitSerialization(t *testing.T) {
	r := signupVerifyRequest(t)
	b := signupVerifySourceBindings(t)
	source, err := phone.NewSignupVerifySource(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{r, signupVerifySourceRequest(r), b, source} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%x"} {
			wire := fmt.Sprintf(verb, value)
			if !strings.Contains(wire, "redacted") || strings.Contains(wire, "123456") || strings.Contains(wire, string(r.SendCommandID)) || strings.Contains(wire, b.ChallengeID) {
				t.Fatalf("%T disclosed signup custody", value)
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, phone.ErrVerificationDisclosure) {
			t.Fatalf("%T permitted implicit JSON disclosure: %v", value, err)
		}
		if _, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, phone.ErrVerificationDisclosure) {
			t.Fatalf("%T permitted implicit text disclosure: %v", value, err)
		}
		if got := value.(slog.LogValuer).LogValue().String(); !strings.Contains(got, "redacted") {
			t.Fatalf("%T permitted structured-log disclosure", value)
		}
	}
	// Result custody must also resist traversal through an enclosing unexported
	// field, where fmt does not invoke methods on the nested private value.
	for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%x"} {
		wire := fmt.Sprintf(verb, struct{ private any }{source})
		if strings.Contains(wire, string(b.SendCommandID)) || strings.Contains(wire, b.ChallengeID) || strings.Contains(wire, string(b.PreAuthTransactionID)) {
			t.Fatal("nested source diagnostics traversed immutable custody")
		}
	}
}
