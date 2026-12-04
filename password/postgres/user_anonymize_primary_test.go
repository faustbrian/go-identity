package passwordpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePrimaryZeroDenies(t *testing.T) {
	for _, source := range []*UserAnonymizePrimarySource{nil, {}} {
		admission, err := source.Prepare(context.Background(), identity.Command{}, UserAnonymizePrimaryRequest{})
		if !errors.Is(err, password.ErrPasswordWork) || admission.primary.custody != nil {
			t.Fatal("unconfigured source returned original authentication custody")
		}
	}
	for _, service := range []*ReauthenticationService{nil, {}} {
		if source, err := NewUserAnonymizePrimarySource(service, UserAnonymizePrimaryConfig{}); err == nil || source != nil {
			t.Fatal("unconfigured password source admitted")
		}
	}
	var admission UserAnonymizePrimaryAdmission
	if _, err := admission.Original(); err == nil {
		t.Fatal("zero admission returned an original session")
	}
	if deadline, err := admission.Deadline(); err == nil || !deadline.IsZero() {
		t.Fatal("zero admission returned a freshness deadline")
	}
}

func TestUserAnonymizePrimaryRejectsWrongTypedScopeBeforeLookup(t *testing.T) {
	source := &UserAnonymizePrimarySource{primary: &EmailPrimarySource{
		config: EmailPrimaryConfig{Audience: "privacy-admin"},
		source: &ReauthenticationService{c: ReauthenticationConfig{
			Repository:  Config{MaximumDuration: time.Second},
			Coordinator: kernel.CoordinatorConfig{AdmissionPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 4}},
		}},
	}}
	spec := anonymizeVerificationSpec()
	command := anonymizeVerificationCommand(t, spec)
	for name, original := range map[string]identity.Command{
		"untyped": {},
		"self target": func() identity.Command {
			self := spec
			self.Binding.UserID = identity.UserID(self.Binding.ActorID)
			return anonymizeVerificationCommand(t, self)
		}(),
		"missing caller and synchronizer": command,
	} {
		t.Run(name, func(t *testing.T) {
			admission, err := source.Prepare(context.Background(), original, UserAnonymizePrimaryRequest{})
			if _, denied := errors.AsType[identity.ForbiddenError](err); !denied || admission.primary.custody != nil {
				t.Fatal("wrong administrative scope reached original-session lookup", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if admission, err := source.Prepare(ctx, command, UserAnonymizePrimaryRequest{}); !errors.Is(err, context.Canceled) || admission.primary.custody != nil {
		t.Fatal("cancellation returned custody or lost its cause", err)
	}
}

func TestUserAnonymizePrimaryCustodyCannotBeSerialized(t *testing.T) {
	request := UserAnonymizePrimaryRequest{Caller: authorization.DecisionContext{
		Request: authorization.Request{Subject: authorization.Subject{ID: "private-administrator"}},
	}}
	for _, value := range []any{request, &UserAnonymizePrimarySource{}, UserAnonymizePrimaryAdmission{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			formatted := fmt.Sprintf(verb, value)
			if !strings.Contains(formatted, "redacted") || strings.Contains(formatted, "private") {
				t.Fatal("diagnostics revealed original authentication custody")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("implicit custody serialization succeeded")
		}
	}
}
