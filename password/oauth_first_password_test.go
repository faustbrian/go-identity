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
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestKeyedOAuthFirstPasswordPassiveContractShape(t *testing.T) {
	request := reflect.TypeFor[password.KeyedOAuthFirstPasswordRequest]()
	wantRequest := []struct {
		name   string
		typeOf reflect.Type
	}{
		{"TenantID", reflect.TypeFor[identity.TenantID]()},
		{"UserID", reflect.TypeFor[identity.UserID]()},
		{"Session", reflect.TypeFor[bearer.BearerCredential]()},
		{"CSRFToken", reflect.TypeFor[session.CSRFToken]()},
		{"Proof", reflect.TypeFor[auth.ReauthenticationProof]()},
		{"Password", reflect.TypeFor[primitive.Secret]()},
		{"Caller", reflect.TypeFor[authorization.DecisionContext]()},
		{"Origin", reflect.TypeFor[string]()},
		{"Network", reflect.TypeFor[string]()},
		{"IdempotencyKey", reflect.TypeFor[identity.IdempotencyKey]()},
	}
	if request.NumField() != len(wantRequest) {
		t.Fatal("portable OAuth first-password request changed its exact native field set")
	}
	for i, want := range wantRequest {
		field := request.Field(i)
		if field.Name != want.name || field.Type != want.typeOf || !field.IsExported() || field.Anonymous || field.Tag != "" {
			t.Fatal("portable OAuth first-password request changed a native field's name, order or nominal type", i)
		}
	}
	result := reflect.TypeFor[password.OAuthFirstPasswordResult]()
	wantResult := []struct {
		name   string
		typeOf reflect.Type
	}{
		{"CommandID", reflect.TypeFor[identity.CommandID]()},
		{"Outcome", reflect.TypeFor[identity.CommitOutcome]()},
		{"CredentialVersion", reflect.TypeFor[uint64]()},
	}
	if result.NumField() != len(wantResult) {
		t.Fatal("portable OAuth first-password result introduced credential or proof custody")
	}
	for i, want := range wantResult {
		field := result.Field(i)
		if field.Name != want.name || field.Type != want.typeOf || !field.IsExported() || field.Anonymous || field.Tag != "" {
			t.Fatal("portable OAuth first-password result changed a native field's name, order or nominal type", i)
		}
	}
	service := reflect.TypeFor[password.KeyedOAuthFirstPasswordService]()
	set, hasSet := service.MethodByName("Set")
	recoverOriginal, hasRecover := service.MethodByName("Recover")
	if service.Kind() != reflect.Interface || service.NumMethod() != 2 || !hasSet || !hasRecover ||
		set.Type != reflect.TypeFor[func(context.Context, password.KeyedOAuthFirstPasswordRequest) (password.OAuthFirstPasswordResult, error)]() ||
		recoverOriginal.Type != reflect.TypeFor[func(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (password.OAuthFirstPasswordResult, error)]() {
		t.Fatal("portable OAuth first-password port changed its exact Set or secret-free Recover signature")
	}
}

func TestKeyedOAuthFirstPasswordRequestRedactsAndPreservesBorrowedCustody(t *testing.T) {
	const rawPassword = "  synthetic-sensitive-password\x00\t "
	secret, err := primitive.NewSecret([]byte(rawPassword))
	if err != nil {
		t.Fatal("invalid disposable password custody")
	}
	defer secret.Destroy()
	const originalBearer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	const originalCSRF = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
	csrf, err := session.ParseCSRFToken(originalCSRF)
	if err != nil {
		t.Fatal("invalid disposable original synchronizer")
	}
	key, err := identity.NewIdempotencyKey([]byte("sensitive-original-request-key"))
	if err != nil {
		t.Fatal("invalid original disposable key")
	}
	caller := authorization.DecisionContext{CorrelationID: "sensitive-original-caller", Request: authorization.Request{Tenant: "sensitive-tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "sensitive-user"}, Action: "identity.password.set", Resource: authorization.Resource{Type: "identity.user", ID: "sensitive-user", Attributes: authorization.Attributes{"original": authorization.StringValue("sensitive-original-attribute")}}}}
	// This inert projection proves carriage only, not authenticated proof issuance.
	proof := auth.ReauthenticationProof{Proof: auth.Proof{ID: "sensitive-original-proof", Tenant: "sensitive-tenant", Subject: "sensitive-user", Method: "sensitive-original-method", Audience: "sensitive-original-audience", IssuedAt: time.Unix(1800000000, 0), ExpiresAt: time.Unix(1800000300, 0)}, SessionID: "sensitive-original-session", SessionVersion: 7, Action: "identity.password.set"}
	request := password.KeyedOAuthFirstPasswordRequest{TenantID: "sensitive-tenant", UserID: "sensitive-user", Session: bearer.NewBearerCredential(originalBearer), CSRFToken: csrf, Proof: proof, Password: secret, Caller: caller, Origin: "https://sensitive-original-origin.invalid", Network: "sensitive-original-network", IdempotencyKey: key}
	for _, value := range []any{password.KeyedOAuthFirstPasswordRequest{}, request, &request} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if fmt.Sprintf(verb, value) != "password.KeyedOAuthFirstPasswordRequest(redacted)" {
				t.Fatal("portable OAuth first-password diagnostics traversed original borrowed inputs")
			}
		}
		if wire, err := json.Marshal(value); len(wire) != 0 || !errors.Is(err, password.ErrSensitiveSerialization) {
			t.Fatal("portable OAuth first-password JSON implicitly exported custody")
		}
		text, ok := value.(interface{ MarshalText() ([]byte, error) })
		if !ok {
			t.Fatal("portable OAuth first-password request has no text-export denial")
		}
		if wire, err := text.MarshalText(); len(wire) != 0 || !errors.Is(err, password.ErrSensitiveSerialization) {
			t.Fatal("portable OAuth first-password text implicitly exported custody")
		}
		var logged bytes.Buffer
		slog.New(slog.NewJSONHandler(&logged, nil)).Info("request", "request", value)
		if !strings.Contains(logged.String(), "password.KeyedOAuthFirstPasswordRequest(redacted)") || strings.Contains(logged.String(), "sensitive-") || strings.Contains(logged.String(), originalBearer) || strings.Contains(logged.String(), originalCSRF) {
			t.Fatal("portable OAuth first-password structured logging disclosed original inputs")
		}
	}
	if !reflect.DeepEqual(request.Proof, proof) || !reflect.DeepEqual(request.Caller, caller) || !reflect.DeepEqual(request.IdempotencyKey, key) || request.TenantID != "sensitive-tenant" || request.UserID != "sensitive-user" || request.Origin != "https://sensitive-original-origin.invalid" || request.Network != "sensitive-original-network" {
		t.Fatal("passive request changed its original borrowed fields or proof instants")
	}
	if request.Session.Token() != originalBearer {
		t.Fatal("passive request changed its original browser bearer")
	}
	if wire, err := request.CSRFToken.Reveal(); err != nil || wire != originalCSRF {
		t.Fatal("diagnostics consumed or changed original synchronizer custody")
	}
	if _, err := csrf.Reveal(); err == nil {
		t.Fatal("passive request copied original synchronizer ownership")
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
