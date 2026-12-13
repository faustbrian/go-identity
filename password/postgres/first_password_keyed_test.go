package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func keyedFirstPasswordUnitFixture(t *testing.T) (*KeyedFirstPasswordService, KeyedFirstPasswordRequest) {
	t.Helper()
	config := KeyedFirstPasswordConfig{RequestKeys: kernel.RequestKeyConfig{Namespace: "first-password", Policy: kernel.CommandQueryPolicy{PolicyVersion: 3}}, ActiveEnvelopeKeyID: "first-input", intentKey: func() [32]byte { return [32]byte{91} }}
	native := &firstPasswordService{c: FirstPasswordConfig{CredentialID: "password", PolicyID: "first-password", Screening: password.HashPreparationConfig{MinimumBytes: 8, MaximumBytes: 128}, Repository: Config{MaximumDuration: time.Second}}}
	keys, err := keyring.New(map[string][]byte{"first-input": bytes.Repeat([]byte{92}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	service := &KeyedFirstPasswordService{native: &FirstPasswordService{read: func() *firstPasswordService { return native }}, crypto: crypto, config: func() KeyedFirstPasswordConfig { return config }, profile: [32]byte{93}}
	secret, err := primitive.NewSecret([]byte(" original first password "))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	code, err := auth.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewSessionSendFlow("original-session", bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{94}, 32))))
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-first-password-key"))
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 7, CorrelationID: "first-password", Request: authorization.Request{Tenant: "tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}, Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: "user"}}}
	return service, KeyedFirstPasswordRequest{TenantID: "tenant", UserID: "user", SendCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Flow: flow, Password: secret, Code: code, Caller: caller, Network: "127.0.0.1", IdempotencyKey: key}
}

func TestKeyedFirstPasswordRequiresNativeComposition(t *testing.T) {
	if _, err := NewKeyedFirstPasswordConfig(kernel.RequestKeyConfig{}, [32]byte{}, ""); err == nil {
		t.Fatal("invalid request custody enabled keyed first password")
	}
	if _, err := NewKeyedFirstPasswordService(nil, KeyedFirstPasswordConfig{}, nil); err == nil {
		t.Fatal("missing native owner enabled keyed first password")
	}
	for _, service := range []*KeyedFirstPasswordService{nil, {}} {
		if out, err := service.Set(t.Context(), KeyedFirstPasswordRequest{}); err == nil || out != (KeyedFirstPasswordResult{}) {
			t.Fatal("unconfigured keyed first password reached native execution")
		}
		if out, err := service.Recover(t.Context(), identity.RecoveryQuery{}, authorization.DecisionContext{}); err == nil || out != (KeyedFirstPasswordResult{}) {
			t.Fatal("unconfigured keyed first password disclosed recovery")
		}
	}
}

func TestKeyedFirstPasswordIntentBindsExactSecretsOriginAndProfile(t *testing.T) {
	service, request := keyedFirstPasswordUnitFixture(t)
	original, err := service.requestIntent(t.Context(), request)
	if err != nil {
		t.Fatal("valid original first-password intent denied", err)
	}
	want, _ := original.Fields()
	for _, test := range []struct {
		name   string
		mutate func(*KeyedFirstPasswordService, *KeyedFirstPasswordRequest)
	}{
		{"password", func(_ *KeyedFirstPasswordService, r *KeyedFirstPasswordRequest) {
			r.Password, _ = primitive.NewSecret([]byte(" another first password "))
			t.Cleanup(r.Password.Destroy)
		}},
		{"code", func(_ *KeyedFirstPasswordService, r *KeyedFirstPasswordRequest) {
			r.Code, _ = auth.NewOneTimeCode("193848")
		}},
		{"Send origin", func(_ *KeyedFirstPasswordService, r *KeyedFirstPasswordRequest) {
			r.SendCommandID = "AgICAgICAgICAgICAgICAg"
		}},
		{"source bearer", func(_ *KeyedFirstPasswordService, r *KeyedFirstPasswordRequest) {
			r.Flow, _ = otp.NewSessionSendFlow("original-session", bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{95}, 32))))
		}},
		{"source session", func(_ *KeyedFirstPasswordService, r *KeyedFirstPasswordRequest) {
			_, _, b, _ := r.Flow.Bindings()
			r.Flow, _ = otp.NewSessionSendFlow("other-session", b)
		}},
		{"network", func(_ *KeyedFirstPasswordService, r *KeyedFirstPasswordRequest) { r.Network = "127.0.0.2" }},
		{"profile", func(s *KeyedFirstPasswordService, _ *KeyedFirstPasswordRequest) { s.profile[0]++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			copyService, copyRequest := *service, request
			test.mutate(&copyService, &copyRequest)
			changed, err := copyService.requestIntent(t.Context(), copyRequest)
			got, _ := changed.Fields()
			if err != nil || reflect.DeepEqual(want, got) {
				t.Fatal("changed first-password intent aliased original", err)
			}
		})
	}
	again, err := service.requestIntent(t.Context(), request)
	got, _ := again.Fields()
	if err != nil || !reflect.DeepEqual(want, got) {
		t.Fatal("exact first-password retry changed stable intent")
	}
	for _, field := range want {
		wire, _ := json.Marshal(field)
		if bytes.Contains(wire, []byte("original first password")) || bytes.Contains(wire, []byte("193847")) {
			t.Fatal("request intent retained plaintext secret")
		}
	}
}

func TestKeyedFirstPasswordInvalidScopeStopsBeforeNativeIO(t *testing.T) {
	service, request := keyedFirstPasswordUnitFixture(t)
	for _, mutate := range []func(*KeyedFirstPasswordRequest){
		func(r *KeyedFirstPasswordRequest) { r.UserID = "foreign" },
		func(r *KeyedFirstPasswordRequest) { r.TenantID = "foreign" },
		func(r *KeyedFirstPasswordRequest) { r.SendCommandID = "invalid" },
		func(r *KeyedFirstPasswordRequest) { r.Flow = otp.SendFlow{} },
		func(r *KeyedFirstPasswordRequest) { r.Code = auth.OneTimeCode{} },
		func(r *KeyedFirstPasswordRequest) { r.Password = primitive.Secret{} },
		func(r *KeyedFirstPasswordRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
	} {
		candidate := request
		mutate(&candidate)
		if _, err := service.requestIntent(t.Context(), candidate); err == nil {
			t.Fatal("unbound keyed first-password intent admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := service.requestIntent(ctx, request); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled first-password request lost context identity")
	}
}

func TestKeyedFirstPasswordInputBindsCompleteMappingAndHasNoSecretCustody(t *testing.T) {
	service, request := keyedFirstPasswordUnitFixture(t)
	native := service.native.read()
	phase := &keyedFirstPasswordPhase{firstPasswordPhase: &firstPasswordPhase{service: native}, service: service}
	op := kernel.FirstPasswordRegistration().Operation
	k := kernel.RequestKeyPreparationBinding{Namespace: service.config().RequestKeys.Namespace, Scope: kernel.RequestKeyScope{TenantID: request.TenantID, ActorID: identity.ActorID(request.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, Admission: kernel.RequestKeyAdmission{CommandID: "AwMDAwMDAwMDAwMDAwMDAw", FingerprintKeyVersion: 1}, Feature: kernel.FirstPasswordRegistration(), PolicyVersion: 3, IntentDigest: [32]byte{96}}
	binding := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: request.TenantID, UserID: request.UserID, ActorID: identity.ActorID(request.UserID), ActorKind: authorization.SubjectUser, RecordID: "password", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: native.c.PolicyID, PolicyVersion: 7, CorrelationID: string(k.Admission.CommandID)}
	input := keyedFirstPasswordInput{Schema: 1, Binding: binding, SendCommandID: request.SendCommandID}
	wire, err := phase.sealInput(t.Context(), k, input)
	if err != nil {
		t.Fatal("cannot seal original native first-password correlation", err)
	}
	defer clear(wire)
	for _, mutate := range []func(*kernel.RequestKeyPreparationBinding){
		func(k *kernel.RequestKeyPreparationBinding) { k.Admission.CommandID = "BAQEBAQEBAQEBAQEBAQEBAQ" },
		func(k *kernel.RequestKeyPreparationBinding) { k.IntentDigest[0]++ },
		func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorID = "foreign" },
		func(k *kernel.RequestKeyPreparationBinding) { k.PolicyVersion++ },
		func(k *kernel.RequestKeyPreparationBinding) { k.Admission.FingerprintKeyVersion++ },
	} {
		changed := k
		mutate(&changed)
		if got, err := phase.RestoreRequestKey(t.Context(), changed, wire); err == nil || got != (identity.CommandBinding{}) {
			t.Fatal("changed mapping disclosed original first-password correlation")
		}
	}
	got, err := phase.RestoreRequestKey(t.Context(), k, wire)
	if err != nil || got != binding {
		t.Fatal("original sealed first-password correlation did not restore", err)
	}
	plain, _ := json.Marshal(input)
	for _, forbidden := range []string{"Password", "Code", "Bearer", "193847", "original first password"} {
		if strings.Contains(string(plain), forbidden) {
			t.Fatal("sealed input acquired caller secret custody")
		}
	}
}

func TestKeyedFirstPasswordDiagnosticCustodyIsRedacted(t *testing.T) {
	_, request := keyedFirstPasswordUnitFixture(t)
	for _, value := range []any{request, KeyedFirstPasswordConfig{}, KeyedFirstPasswordService{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if text := fmt.Sprintf(verb, value); !strings.Contains(text, "redacted") {
				t.Fatal("keyed first-password formatting traversed custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("keyed first-password JSON exported custody")
		}
		if value, ok := value.(interface{ MarshalText() ([]byte, error) }); ok {
			if wire, err := value.MarshalText(); err == nil || len(wire) != 0 {
				t.Fatal("keyed first-password text exported custody")
			}
		}
	}
}
