package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestOneTapLinkStartConfigurationRefusesMissingSessionCustody(t *testing.T) {
	var invalid identity.InvalidInputError
	for name, c := range map[string]OneTapLinkStartConfig{
		"no CSRF keys":       {Session: sessionpg.SessionServiceConfig{Repository: sessionpg.Config{Schema: "sessions"}}, Start: OneTapStartConfig{Session: sessionpg.Config{Schema: "sessions"}}},
		"foreign sessions":   {CSRFKeys: make([]session.CSRFKey, 1), Session: sessionpg.SessionServiceConfig{Repository: sessionpg.Config{Schema: "other"}}, Start: OneTapStartConfig{Session: sessionpg.Config{Schema: "sessions"}}},
		"too many CSRF keys": {CSRFKeys: make([]session.CSRFKey, 5)},
	} {
		if _, err := NewAssertionOneTapLinkStartService(nil, c); !errors.As(err, &invalid) {
			t.Fatal(name, "was not refused as invalid configuration", err)
		}
	}
}

func TestOneTapLinkStartRefusesUnselectedOwner(t *testing.T) {
	var invalid identity.InvalidInputError
	if _, err := (*OneTapStartService)(nil).StartLink(context.Background(), OneTapLinkStartRequest{}); !errors.As(err, &invalid) {
		t.Fatal("a nil owner accepted a link start", err)
	}
	if _, err := (&OneTapStartService{}).StartLink(context.Background(), OneTapLinkStartRequest{}); !errors.As(err, &invalid) {
		t.Fatal("a sign-in owner accepted a link start", err)
	}
}

func TestOneTapLinkStartRequestRedactsSessionBearer(t *testing.T) {
	r := OneTapLinkStartRequest{Session: auth.NewBearerCredential("session-bearer-secret")}
	if text := fmt.Sprintf("%v %+v %#v", r, r, r); strings.Contains(text, "session-bearer-secret") {
		t.Fatal("formatting exposed the session bearer")
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("the link start request was serializable")
	}
	if _, err := json.Marshal(OneTapLinkStartConfig{}); err == nil {
		t.Fatal("the link start configuration was serializable")
	}
}

func TestOneTapLinkCallbackCommandIsTheStartUsersOwn(t *testing.T) {
	startID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.OneTapLinkStartOperation()
	start := identity.CommandBinding{CommandID: startID, CorrelationID: string(startID), TenantID: "tenant-a", UserID: "member-a", ActorID: "member-a",
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: string(flow), PolicyID: "one-tap", PolicyVersion: 1}
	callback, err := oneTapLinkCallbackBinding(start)
	if err != nil {
		t.Fatal(err)
	}
	link := kernel.OneTapLinkCallbackOperation()
	want := start
	want.CommandID, want.CorrelationID = callback.CommandID, string(startID)
	want.OperationID, want.SchemaID, want.SchemaVersion = link.OperationID, link.SchemaID, link.SchemaVersion
	if callback != want || callback.CommandID == startID {
		t.Fatal("the link callback changed the start's user, flow or policy")
	}
	if again, err := oneTapLinkCallbackBinding(start); err != nil || again != callback {
		t.Fatal("the link callback command is not stable", err)
	}
	other := start
	other.UserID, other.ActorID = "member-b", "member-b"
	if theirs, err := oneTapLinkCallbackBinding(other); err != nil || theirs.CommandID == callback.CommandID {
		t.Fatal("two users' starts share a link callback command", err)
	}
	anonymous := start
	anonymous.AnonymousFlowID = string(flow)
	if _, err := oneTapLinkCallbackBinding(anonymous); err == nil {
		t.Fatal("an anonymous binding derived a link callback")
	}
	signin := start
	signin.SchemaID = kernel.OneTapStartOperation().SchemaID
	if _, err := oneTapLinkCallbackBinding(signin); err == nil {
		t.Fatal("a sign-in start derived a link callback")
	}
}

func TestOneTapLinkCompletionRefusesSigninOwner(t *testing.T) {
	var invalid identity.InvalidInputError
	if _, err := NewAssertionOneTapLinkCompletionService(&OneTapStartService{}, OneTapLinkCompletionConfig{ConfigurationID: "link", FlowKeys: map[uint32]session.DigestKey{1: {}}}); !errors.As(err, &invalid) {
		t.Fatal("a sign-in start owner selected link completion", err)
	}
	if _, err := (&OneTapLinkCompletionService{}).Link(context.Background(), OneTapLinkCallbackRequest{}); !errors.As(err, &invalid) {
		t.Fatal("an unconfigured link completion ran", err)
	}
	if text := fmt.Sprintf("%v %+v", OneTapLinkCallbackRequest{Session: auth.NewBearerCredential("session-bearer-secret")}, OneTapLinkCompletionConfig{}); strings.Contains(text, "session-bearer-secret") {
		t.Fatal("formatting exposed the session bearer")
	}
}

func TestOneTapLinkRecoveryRefusesUnselectedOwner(t *testing.T) {
	var invalid identity.InvalidInputError
	s := &OneTapLinkCompletionService{}
	if _, err := s.LinkRecoveryQuery(context.Background(), "AQEBAQEBAQEBAQEBAQEBAQ", "member-a"); !errors.As(err, &invalid) {
		t.Fatal("an unconfigured owner derived a recovery query", err)
	}
	if _, err := s.RecoverLink(context.Background(), identity.RecoveryQuery{}, authorization.DecisionContext{}); !errors.As(err, &invalid) {
		t.Fatal("an unconfigured owner recovered a link", err)
	}
}
