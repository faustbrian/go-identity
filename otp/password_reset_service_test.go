package otp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestPasswordResetRequestBoundsAndRedaction(t *testing.T) {
	flow, err := otp.NewPreAuthSendFlow(preAuthID(), bearer.NewBearerCredential(strings.Repeat("A", 43)))
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := primitive.NewSecret([]byte(" public-test-password "))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	r := otp.PasswordResetRequest{TenantID: "tenant", Flow: flow, SendCommandID: command, Code: code, NewPassword: secret, Network: "192.0.2.1", Device: "browser", Caller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "reset"}, Action: "identity.otp.password-reset", Resource: authorization.Resource{Type: "identity.flow", ID: authorization.ResourceID(preAuthID())}}}}
	if err := r.Validate(); err != nil {
		t.Fatal("bounded original request denied", err)
	}
	for _, kind := range []authorization.SubjectKind{authorization.SubjectUser, authorization.SubjectAPIKey, authorization.SubjectServiceAccount, "unknown"} {
		t.Run("caller kind "+string(kind), func(t *testing.T) {
			candidate := r
			candidate.Caller = r.Caller.Clone()
			candidate.Caller.Request.Subject.Kind = kind
			err := candidate.Validate()
			if kind == "unknown" {
				if !errors.Is(err, otp.ErrInvalidAttempt) {
					t.Fatalf("unknown caller kind accepted: %v", err)
				}
			} else if err != nil {
				t.Fatalf("supported caller kind denied: %v", err)
			}
		})
	}
	for _, size := range []int{0, 128, 129} {
		t.Run(fmt.Sprintf("caller ID bytes %d", size), func(t *testing.T) {
			candidate := r
			candidate.Caller = r.Caller.Clone()
			candidate.Caller.Request.Subject.ID = authorization.SubjectID(strings.Repeat("a", size))
			err := candidate.Validate()
			if size == 128 {
				if err != nil {
					t.Fatalf("maximum bounded caller ID denied: %v", err)
				}
			} else if !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatalf("unbounded caller ID accepted: %v", err)
			}
		})
	}
	for _, size := range []int{64, 65} {
		attrs := make(authorization.Attributes, size)
		groups := make([]authorization.SubjectID, size)
		for i := range size {
			attrs[authorization.AttributeName(fmt.Sprintf("attribute-%d", i))] = authorization.StringValue("value")
			groups[i] = authorization.SubjectID(fmt.Sprintf("group-%d", i))
		}
		for _, field := range []string{"request", "subject", "resource", "environment", "groups"} {
			t.Run(fmt.Sprintf("caller %s count %d", field, size), func(t *testing.T) {
				candidate := r
				candidate.Caller = r.Caller.Clone()
				switch field {
				case "request":
					candidate.Caller.Request.Attributes = attrs
				case "subject":
					candidate.Caller.Request.Subject.Attributes = attrs
				case "resource":
					candidate.Caller.Request.Resource.Attributes = attrs
				case "environment":
					candidate.Caller.Request.Environment.Attributes = attrs
				case "groups":
					candidate.Caller.Request.Subject.Groups = groups
				}
				err := candidate.Validate()
				if size == 64 {
					if err != nil {
						t.Fatalf("maximum bounded caller collection denied: %v", err)
					}
				} else if !errors.Is(err, otp.ErrInvalidAttempt) {
					t.Fatalf("unbounded caller collection accepted: %v", err)
				}
			})
		}
	}
	for name, mutate := range map[string]func(*otp.PasswordResetRequest){
		"zero flow": func(r *otp.PasswordResetRequest) { r.Flow = otp.SendFlow{} },
		"session": func(r *otp.PasswordResetRequest) {
			r.Flow, _ = otp.NewSessionSendFlow("session", bearer.NewBearerCredential(strings.Repeat("A", 43)))
		},
		"foreign tenant":  func(r *otp.PasswordResetRequest) { r.TenantID = "other" },
		"other action":    func(r *otp.PasswordResetRequest) { r.Caller.Request.Action = "identity.otp.signin" },
		"invalid send":    func(r *otp.PasswordResetRequest) { r.SendCommandID = "bad" },
		"zero code":       func(r *otp.PasswordResetRequest) { r.Code = auth.OneTimeCode{} },
		"zero password":   func(r *otp.PasswordResetRequest) { r.NewPassword = primitive.Secret{} },
		"noncanonical IP": func(r *otp.PasswordResetRequest) { r.Network = "2001:0db8::1" },
		"IP zone":         func(r *otp.PasswordResetRequest) { r.Network = "fe80::1%en0" },
		"empty device":    func(r *otp.PasswordResetRequest) { r.Device = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			bad.Caller = r.Caller.Clone()
			mutate(&bad)
			if err := bad.Validate(); !errors.Is(err, otp.ErrInvalidAttempt) {
				t.Fatalf("malformed request: %v", err)
			}
		})
	}
	if _, err := json.Marshal(r); !errors.Is(err, otp.ErrSensitiveSerialization) {
		t.Fatalf("request serialized: %v", err)
	}
	if _, err := r.MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) {
		t.Fatal(err)
	}
	for _, text := range []string{fmt.Sprintf("%+v", r), r.LogValue().String()} {
		if strings.Contains(text, "123456") || strings.Contains(text, "public-test-password") || strings.Contains(text, "192.0.2.1") {
			t.Fatal("request disclosed sensitive input")
		}
	}
}

func TestPasswordResetRecoveryRetainsOnlyDistinctOriginalCorrelation(t *testing.T) {
	send, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := otp.CheckRecoveryBindings{SendCommandID: send, Attempt: otp.AttemptRecoveryIdentity{CommandID: command, TenantID: "tenant", AttemptID: otp.AttemptID(base64.RawURLEncoding.EncodeToString(bytesOf(16, 1))), Fingerprint: otp.AttemptFingerprint(base64.RawURLEncoding.EncodeToString(bytesOf(32, 2))), FingerprintKeyVersion: 7}, ExpectedVersion: 3, DigestKeyVersion: 9, ScopeDigest: [32]byte{4}}
	r, err := otp.NewPasswordResetRecovery(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Bindings()
	if err != nil || got != b {
		t.Fatal("original reset recovery changed", err)
	}
	got.ExpectedVersion++
	if original, _ := r.Bindings(); original != b {
		t.Fatal("recovery mutated through projection")
	}
	b.Attempt.CommandID = send
	if _, err := otp.NewPasswordResetRecovery(b); !errors.Is(err, otp.ErrInvalidAttempt) {
		t.Fatalf("same send/consume command accepted: %v", err)
	}
	if _, err := (otp.PasswordResetRecovery{}).Bindings(); !errors.Is(err, otp.ErrInvalidAttempt) {
		t.Fatalf("zero recovery accepted: %v", err)
	}
	for _, value := range []any{r, otp.PasswordResetRecoveryRequest{Recovery: r}} {
		if _, err := json.Marshal(value); !errors.Is(err, otp.ErrSensitiveSerialization) {
			t.Fatalf("recovery serialized: %v", err)
		}
		if strings.Contains(fmt.Sprintf("%+v", value), string(command)) {
			t.Fatal("recovery disclosed private correlation")
		}
	}
	request := otp.PasswordResetRecoveryRequest{Recovery: r}
	result := otp.PasswordResetResult{CommandID: command, Recovery: r}
	for _, text := range []string{r.LogValue().String(), request.LogValue().String(), result.LogValue().String(), fmt.Sprintf("%+v", result)} {
		if strings.Contains(text, string(command)) {
			t.Fatal("reset diagnostics disclosed private correlation")
		}
	}
	if _, err := json.Marshal(result); !errors.Is(err, otp.ErrSensitiveSerialization) {
		t.Fatalf("result serialized: %v", err)
	}
}
