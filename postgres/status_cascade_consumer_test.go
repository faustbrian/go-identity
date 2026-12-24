package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestStatusCascadeConsumerRejectsInvalidInput(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := StatusCascadeConsumerScope{TenantID: "tenant", UserID: "user", CascadeID: cascade, CommandID: command}
	selection := StatusCascadeConsumerSelection{ID: identity.PasswordCompromiseConsumers()[0], Contract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}}
	if !statusCascadeConsumerSelectionValid(scope, selection) {
		t.Fatal("a well-formed selection must validate")
	}
	for name, mutate := range map[string]func(*StatusCascadeConsumerScope, *StatusCascadeConsumerSelection){
		"cascade":     func(s *StatusCascadeConsumerScope, _ *StatusCascadeConsumerSelection) { s.CascadeID = "x" },
		"command":     func(s *StatusCascadeConsumerScope, _ *StatusCascadeConsumerSelection) { s.CommandID = "x" },
		"tenant":      func(s *StatusCascadeConsumerScope, _ *StatusCascadeConsumerSelection) { s.TenantID = "" },
		"consumer":    func(_ *StatusCascadeConsumerScope, c *StatusCascadeConsumerSelection) { c.ID = "identity/other" },
		"version":     func(_ *StatusCascadeConsumerScope, c *StatusCascadeConsumerSelection) { c.Contract.Version = 0 },
		"fingerprint": func(_ *StatusCascadeConsumerScope, c *StatusCascadeConsumerSelection) { c.Contract.Fingerprint = [32]byte{} },
	} {
		s, c := scope, selection
		mutate(&s, &c)
		if statusCascadeConsumerSelectionValid(s, c) {
			t.Fatal("invalid selection admitted:", name)
		}
	}
	ctx := context.Background()
	if _, err := LockStatusCascadeConsumer(ctx, nil, scope, selection); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a nil transaction must be invalid", err)
	}
	if _, err := AcknowledgeStatusCascadeConsumer(ctx, nil, scope, selection, "waived"); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("an unregistered outcome must be invalid", err)
	}
	if _, err := ReadStatusCascadeSettlement(ctx, nil, scope); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a nil transaction must be invalid", err)
	}
}

func TestStatusConsumerAcknowledgementMigrationSource(t *testing.T) {
	if _, err := (StatusConsumerAcknowledgementMigrationSource{}).Load(context.Background()); err == nil {
		t.Fatal("a zero version must be refused")
	}
	steps, err := (StatusConsumerAcknowledgementMigrationSource{Version: 7}).Load(context.Background())
	if err != nil || len(steps) != 1 || steps[0].Version() != 7 || steps[0].Name() != "identity_status_consumer_acknowledgements" {
		t.Fatal("one creation step", err)
	}
	sql := steps[0].UpSQL()
	for _, want := range []string{"lock_timeout", "REFERENCES identity.status_consumers(tenant_id,cascade_id,consumer_id)", "'applied','not_applicable','limited'"} {
		if !strings.Contains(sql, want) {
			t.Fatal("creation step lacks", want)
		}
	}
}
