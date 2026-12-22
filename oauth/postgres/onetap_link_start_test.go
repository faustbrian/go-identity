package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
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
