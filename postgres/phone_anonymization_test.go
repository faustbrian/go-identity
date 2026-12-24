package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func phoneLifecycleTestConfig() PhoneLifecycleConfig {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		panic(err)
	}
	return PhoneLifecycleConfig{MaximumDuration: time.Second, ConsumerContract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 1, RetainedKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: 24 * time.Hour,
		CurrentEvidenceKeyVersion: 5, RetainedEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

func TestPhoneLifecycleContributorRejectsInvalidConfigurationWithoutIO(t *testing.T) {
	if _, err := NewPhoneLifecycleContributor(nil, phoneLifecycleTestConfig()); err == nil {
		t.Fatal("contributor accepted a nil pool")
	}
	pool := &database.Pool{}
	for name, edit := range map[string]func(*PhoneLifecycleConfig){
		"zero duration":          func(c *PhoneLifecycleConfig) { c.MaximumDuration = 0 },
		"long duration":          func(c *PhoneLifecycleConfig) { c.MaximumDuration = 6 * time.Second },
		"zero contract":          func(c *PhoneLifecycleConfig) { c.ConsumerContract = StatusConsumerContract{} },
		"zero policy":            func(c *PhoneLifecycleConfig) { c.RetentionPolicyVersion = 0 },
		"missing identifier key": func(c *PhoneLifecycleConfig) { c.CurrentKeyVersion = 2 },
		"no cooldown":            func(c *PhoneLifecycleConfig) { c.ReuseCooldown = 0 },
		"missing evidence key":   func(c *PhoneLifecycleConfig) { c.CurrentEvidenceKeyVersion = 6 },
		"no evidence keys":       func(c *PhoneLifecycleConfig) { c.RetainedEvidenceKeys = nil },
	} {
		c := phoneLifecycleTestConfig()
		edit(&c)
		if _, err := NewPhoneLifecycleContributor(pool, c); err == nil {
			t.Fatal(name, "accepted")
		}
	}
}

func TestPhoneLifecycleConfigRedactsKeys(t *testing.T) {
	c := phoneLifecycleTestConfig()
	if got := fmt.Sprintf("%+v", c); got != "postgres.PhoneLifecycleConfig(redacted)" {
		t.Fatal("config exposed keys", got)
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("config serialized keys")
	}
	if got := fmt.Sprintf("%#v", &PhoneLifecycleContributor{}); got != "postgres.PhoneLifecycleContributor(redacted)" {
		t.Fatal("contributor exposed state", got)
	}
}

type unusablePhoneLifecycleTx struct{ pgx.Tx }

func TestPhoneLifecycleContributorRejectsInvalidInvocationBeforeIO(t *testing.T) {
	p := &PhoneLifecycleContributor{pool: &database.Pool{}, config: phoneLifecycleTestConfig()}
	defer func() {
		if recover() != nil {
			t.Fatal("invalid invocation reached database IO")
		}
	}()
	valid := PhoneLifecycleCommand{TenantID: "tenant", SubjectID: "subject", SnapshotID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ExpectedVersion: 2, PrivacyEpoch: 2}
	for name, edit := range map[string]func(*PhoneLifecycleCommand){
		"tenant":     func(c *PhoneLifecycleCommand) { c.TenantID = "" },
		"subject":    func(c *PhoneLifecycleCommand) { c.SubjectID = "" },
		"snapshot":   func(c *PhoneLifecycleCommand) { c.SnapshotID = "short" },
		"generation": func(c *PhoneLifecycleCommand) { c.Generation = 0 },
		"command":    func(c *PhoneLifecycleCommand) { c.CommandID = "bad" },
		"version":    func(c *PhoneLifecycleCommand) { c.ExpectedVersion = 0 },
		"epoch":      func(c *PhoneLifecycleCommand) { c.PrivacyEpoch = 0 },
	} {
		c := valid
		edit(&c)
		if _, err := p.ContributeLifecycle(context.Background(), c); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "subject", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1}
	var typedNil *unusablePhoneLifecycleTx
	for name, tx := range map[string]pgx.Tx{"nil": nil, "typed nil": typedNil} {
		if _, err := p.ReadUserAnonymizePhoneCompletion(context.Background(), tx, scope); err == nil {
			t.Fatal(name, "transaction accepted")
		}
	}
	scope.Generation = 0
	if _, err := p.ReadUserAnonymizePhoneCompletion(context.Background(), &unusablePhoneLifecycleTx{}, scope); err == nil {
		t.Fatal("malformed scope accepted")
	}
	for _, limit := range []int{0, 1001} {
		if _, err := p.PurgeExpiredPhoneVerificationHistory(context.Background(), "tenant", limit); err == nil {
			t.Fatal("unbounded purge accepted", limit)
		}
	}
}

func TestPhoneHistoryDigestSeparatesFieldsUsersAndTenants(t *testing.T) {
	key := [32]byte{1}
	base := phoneHistoryDigest(key, "tenant", "identifier", "user", "phone")
	for name, other := range map[string][32]byte{
		"user":   phoneHistoryDigest(key, "tenant", "identifier", "other", "phone"),
		"tenant": phoneHistoryDigest(key, "other", "identifier", "user", "phone"),
		"field":  phoneHistoryDigest(key, "tenant", "command", "user", "phone"),
		"split":  phoneHistoryDigest(key, "tenant", "identifier", "userphone", ""),
		"key":    phoneHistoryDigest([32]byte{2}, "tenant", "identifier", "user", "phone"),
	} {
		if other == base {
			t.Fatal("digest did not separate", name)
		}
	}
}

func TestPhoneAnonymizationMigrationIsForwardOnlyAndDigestOnly(t *testing.T) {
	if _, err := (PhoneAnonymizationMigrationSource{}).Load(context.Background()); err == nil {
		t.Fatal("zero version accepted")
	}
	steps, err := PhoneAnonymizationMigrationSource{Version: 7}.Load(context.Background())
	if err != nil || len(steps) != 1 || steps[0].DownSQL() != "" {
		t.Fatal("migration is not one forward-only step", err)
	}
	retired := phoneAnonymizationSQL[strings.Index(phoneAnonymizationSQL, "phone_verification_history_retired ("):strings.Index(phoneAnonymizationSQL, "CREATE INDEX")]
	for _, column := range []string{"user_id", "identifier_id ", "command_id ", "canonical_value"} {
		if strings.Contains(retired, column) {
			t.Fatal("retired history stores", column)
		}
	}
	if !strings.Contains(retired, "retain_until timestamptz NOT NULL") {
		t.Fatal("retired history has no retention bound")
	}
}

func TestPhoneCompletionPendingWrapsOnlyAbsence(t *testing.T) {
	absent := phoneCompletionPending(ErrPhoneLifecycleCheckpointAbsent)
	if !errors.Is(absent, ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrPhoneLifecycleCheckpointAbsent) {
		t.Fatal("an absent phone checkpoint must read as retryable pending and keep its own sentinel")
	}
	for _, other := range []error{nil, identity.UnavailableError{}, identity.InvalidInputError{Field: "x"}, identity.ConflictError{}} {
		if got := phoneCompletionPending(other); got != other || got != nil && errors.Is(got, ErrUserAnonymizeCompletionPending) {
			t.Fatal("a non-absent outcome must pass unchanged", other)
		}
	}
}
