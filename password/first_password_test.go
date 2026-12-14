package password_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	primitive "github.com/faustbrian/go-password/v2"
)

// These fields deliberately mirror the published native nominal types without
// importing a PostgreSQL adapter or granting any source/recovery authority.
func TestKeyedFirstPasswordPassiveContractShape(t *testing.T) {
	request := reflect.TypeFor[password.KeyedFirstPasswordRequest]()
	wantRequest := []struct {
		name   string
		typeOf reflect.Type
	}{
		{"TenantID", reflect.TypeFor[identity.TenantID]()},
		{"UserID", reflect.TypeFor[identity.UserID]()},
		{"SendCommandID", reflect.TypeFor[identity.CommandID]()},
		{"Flow", reflect.TypeFor[otp.SendFlow]()},
		{"Code", reflect.TypeFor[auth.OneTimeCode]()},
		{"Password", reflect.TypeFor[primitive.Secret]()},
		{"Caller", reflect.TypeFor[authorization.DecisionContext]()},
		{"Network", reflect.TypeFor[string]()},
		{"IdempotencyKey", reflect.TypeFor[identity.IdempotencyKey]()},
	}
	if request.NumField() != len(wantRequest) {
		t.Fatal("portable first-password request changed its exact native field set")
	}
	for i, want := range wantRequest {
		field := request.Field(i)
		if field.Name != want.name || field.Type != want.typeOf || !field.IsExported() || field.Anonymous || field.Tag != "" {
			t.Fatal("portable first-password request changed a native field's name, order or nominal type", i)
		}
	}
	result := reflect.TypeFor[password.KeyedFirstPasswordResult]()
	wantResult := []struct {
		name   string
		typeOf reflect.Type
	}{
		{"CommandID", reflect.TypeFor[identity.CommandID]()},
		{"Outcome", reflect.TypeFor[identity.CommitOutcome]()},
		{"CredentialVersion", reflect.TypeFor[uint64]()},
	}
	if result.NumField() != len(wantResult) {
		t.Fatal("portable first-password result introduced credential or legacy recovery custody")
	}
	for i, want := range wantResult {
		field := result.Field(i)
		if field.Name != want.name || field.Type != want.typeOf || !field.IsExported() || field.Anonymous || field.Tag != "" {
			t.Fatal("portable first-password result changed a native field's name, order or nominal type", i)
		}
	}
	service := reflect.TypeFor[password.KeyedFirstPasswordService]()
	set, hasSet := service.MethodByName("SetFirstPassword")
	recoverOriginal, hasRecover := service.MethodByName("RecoverFirstPassword")
	if service.Kind() != reflect.Interface || service.NumMethod() != 2 || !hasSet || !hasRecover ||
		set.Type != reflect.TypeFor[func(context.Context, password.KeyedFirstPasswordRequest) (password.KeyedFirstPasswordResult, error)]() ||
		recoverOriginal.Type != reflect.TypeFor[func(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.KeyedFirstPasswordResult, error)]() {
		t.Fatal("portable first-password port changed its exact Set or secret-free Recover signature")
	}
}

func TestKeyedFirstPasswordRequestRedactsAndPreservesBorrowedCustody(t *testing.T) {
	const rawPassword = "  synthetic-sensitive-password\x00\t "
	secret, err := primitive.NewSecret([]byte(rawPassword))
	if err != nil {
		t.Fatal("invalid disposable password custody")
	}
	defer secret.Destroy()
	const originalBearer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	flow, err := otp.NewSessionSendFlow("sensitive-original-session", bearer.NewBearerCredential(originalBearer))
	if err != nil {
		t.Fatal("invalid original disposable flow")
	}
	code, err := auth.NewOneTimeCode("005013")
	if err != nil {
		t.Fatal("invalid disposable original code")
	}
	originalCodeDigest, err := code.CommandDigest([32]byte{1}, "password.first-password.test.code")
	if err != nil {
		t.Fatal("original disposable code digest unavailable")
	}
	key, err := identity.NewIdempotencyKey([]byte("sensitive-original-request-key"))
	if err != nil {
		t.Fatal("invalid original disposable key")
	}
	caller := authorization.DecisionContext{CorrelationID: "sensitive-original-caller", Request: authorization.Request{Tenant: "sensitive-tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "sensitive-user"}, Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: "sensitive-user", Attributes: authorization.Attributes{"original": authorization.StringValue("sensitive-original-attribute")}}}}
	request := password.KeyedFirstPasswordRequest{TenantID: "sensitive-tenant", UserID: "sensitive-user", SendCommandID: "sensitive-original-send", Flow: flow, Code: code, Password: secret, Caller: caller, Network: "sensitive-original-network", IdempotencyKey: key}
	for _, value := range []any{password.KeyedFirstPasswordRequest{}, request, &request} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if fmt.Sprintf(verb, value) != "password.KeyedFirstPasswordRequest(redacted)" {
				t.Fatal("portable first-password diagnostics traversed original borrowed inputs")
			}
		}
		if wire, err := json.Marshal(value); len(wire) != 0 || !errors.Is(err, password.ErrSensitiveSerialization) {
			t.Fatal("portable first-password JSON implicitly exported custody")
		}
		text, ok := value.(interface{ MarshalText() ([]byte, error) })
		if !ok {
			t.Fatal("portable first-password request has no text-export denial")
		}
		if wire, err := text.MarshalText(); len(wire) != 0 || !errors.Is(err, password.ErrSensitiveSerialization) {
			t.Fatal("portable first-password text implicitly exported custody")
		}
		var logged bytes.Buffer
		slog.New(slog.NewJSONHandler(&logged, nil)).Info("request", "request", value)
		if !strings.Contains(logged.String(), "password.KeyedFirstPasswordRequest(redacted)") || strings.Contains(logged.String(), "sensitive-") || strings.Contains(logged.String(), "005013") || strings.Contains(logged.String(), originalBearer) {
			t.Fatal("portable first-password structured logging disclosed original inputs")
		}
	}
	retainedCodeDigest, err := request.Code.CommandDigest([32]byte{1}, "password.first-password.test.code")
	if err != nil || retainedCodeDigest != originalCodeDigest || !reflect.DeepEqual(request.Flow, flow) || !reflect.DeepEqual(request.Caller, caller) || !reflect.DeepEqual(request.IdempotencyKey, key) || request.TenantID != "sensitive-tenant" || request.UserID != "sensitive-user" || request.SendCommandID != "sensitive-original-send" || request.Network != "sensitive-original-network" {
		t.Fatal("passive request changed its original borrowed fields")
	}
	if err := request.Password.Use(func(raw []byte) error {
		if string(raw) != rawPassword {
			t.Error("passive request normalized or replaced raw password bytes")
		}
		return nil
	}); err != nil {
		t.Fatal("diagnostics consumed or destroyed borrowed password custody")
	}
	secret.Destroy()
	if request.Password.Len() != 0 {
		t.Fatal("passive request copied caller password ownership")
	}
}
