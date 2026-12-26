package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func TestRiskUserAnonymizeContributorRefusesInvalidConfiguration(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeConfig{Schema: "risk_store", VelocityWindow: time.Hour, MaximumDuration: time.Second,
		ConsumerContract: identitypostgres.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	pool, err := database.Connect(context.Background(), database.Config{DSN: "postgres://127.0.0.1:1/unused?sslmode=disable", StartupPolicy: database.StartupLazy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Shutdown(context.Background()) })
	if _, err := NewUserAnonymizeContributor(pool, valid); err != nil {
		t.Fatal("refused a valid config", err)
	}
	if _, err := NewUserAnonymizeContributor(nil, valid); err == nil {
		t.Fatal("accepted a nil pool")
	}
	for name, change := range map[string]func(*UserAnonymizeConfig){
		"schema":       func(c *UserAnonymizeConfig) { c.Schema = "Bad Schema" },
		"short window": func(c *UserAnonymizeConfig) { c.VelocityWindow = time.Millisecond },
		"long window":  func(c *UserAnonymizeConfig) { c.VelocityWindow = time.Hour + time.Second },
		"duration":     func(c *UserAnonymizeConfig) { c.MaximumDuration = 6 * time.Second },
		"contract":     func(c *UserAnonymizeConfig) { c.ConsumerContract = identitypostgres.StatusConsumerContract{} },
		"retention":    func(c *UserAnonymizeConfig) { c.RetentionPolicyVersion = 0 },
		"current key":  func(c *UserAnonymizeConfig) { c.CurrentKeyVersion = 6 },
		"key version": func(c *UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}
			c.CurrentKeyVersion = 7
		},
	} {
		c := valid
		change(&c)
		var invalid identity.InvalidInputError
		if _, err := NewUserAnonymizeContributor(pool, c); !errors.As(err, &invalid) {
			t.Fatal("accepted invalid config", name, err)
		}
	}
	if text := fmt.Sprintf("%v %+v", valid, UserAnonymizeResult{}); strings.Contains(text, "risk_store") || !strings.Contains(text, "redacted") {
		t.Fatal("configuration or result formatting leaked", text)
	}
	if len(userAnonymizeEnvelopeTombstone) != 100 {
		t.Fatal("the tombstone is not the shortest envelope the evidence CHECK allows")
	}
}

func TestRiskUserAnonymizeMigrationSourceBindsSchema(t *testing.T) {
	steps, err := (UserAnonymizeMigrationSource{Schema: "risk_store", Version: 1}).Load(context.Background())
	if err != nil || len(steps) != 1 || !strings.Contains(steps[0].UpSQL(), `"risk_store".user_anonymizations`) || strings.Contains(steps[0].UpSQL(), "@schema@") {
		t.Fatal("checkpoint step", err)
	}
	for name, source := range map[string]UserAnonymizeMigrationSource{"zero": {Schema: "risk_store"}, "schema": {Schema: "Bad", Version: 1}} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatal("accepted invalid source", name)
		}
	}
}
