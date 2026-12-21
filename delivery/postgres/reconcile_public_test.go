package postgres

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
	"github.com/faustbrian/go-identity/delivery"
)

type reconcileQueryFunc func(context.Context, delivery.OutcomeQuery) (delivery.OutcomeObservation, error)

func (f reconcileQueryFunc) QueryOutcome(ctx context.Context, q delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
	return f(ctx, q)
}

func TestReconciliationRecoveryRequiresOwnedComposition(t *testing.T) {
	if _, err := (&EnqueueService{}).RecoverReconciliation(context.Background(), identity.RecoveryQuery{}, authorization.DecisionContext{}); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("zero composition admitted recovery", err)
	}
}

func TestPublicReconciliationConfigurationAndRedaction(t *testing.T) {
	c := EnqueueConfig{Timeout: 2 * time.Second, StateTracking: true, Custody: ContributorConfig{ProviderProfiles: map[uint64]ProviderProfile{1: {Provider: "provider", PolicyVersion: 1}}}, Reconciliation: &ReconciliationConfig{Timeout: time.Second, Concurrency: 1, Providers: []ReconciliationProvider{{TenantID: "tenant", ProviderConfigVersion: 1, ActorID: "query-service", Querier: reconcileQueryFunc(func(context.Context, delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
		return delivery.OutcomeObservation{}, delivery.ErrUnavailable
	})}}}}
	if _, err := reconciliationConfiguration(c); err != nil {
		t.Fatal(err)
	}
	bad := c
	bad.StateTracking = false
	if _, err := reconciliationConfiguration(bad); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("untracked query enabled", err)
	}
	c.Reconciliation.Providers[0].Querier = nil
	if _, err := reconciliationConfiguration(c); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("missing real querier enabled", err)
	}
	request := ReconcileCommandRequest{Checkpoint: "synthetic-private-checkpoint"}
	if strings.Contains(fmt.Sprintf("%+v", request), request.Checkpoint) {
		t.Fatal("checkpoint diagnostic disclosure")
	}
	if _, err := json.Marshal(request); !errors.Is(err, delivery.ErrSerializationForbidden) {
		t.Fatal("checkpoint serialization", err)
	}
	if _, err := (&EnqueueService{}).Reconcile(context.Background(), request); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("zero service granted query", err)
	}
}

func TestNotificationReconciliationRetryRequiresRetainedProviderContract(t *testing.T) {
	c := EnqueueConfig{Timeout: 2 * time.Second, StateTracking: true, Policies: map[uint64]delivery.Config{1: delivery.DefaultConfig()}, Custody: ContributorConfig{ProviderProfiles: map[uint64]ProviderProfile{1: {Provider: "provider", PolicyVersion: 1}}}, Reconciliation: &ReconciliationConfig{Timeout: time.Second, Concurrency: 1, Providers: []ReconciliationProvider{{TenantID: "tenant", ProviderConfigVersion: 1, ActorID: "query-service", Querier: reconcileQueryFunc(func(context.Context, delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
		return delivery.OutcomeObservation{}, delivery.ErrUnavailable
	}), NotificationRetry: &NotificationRetryProfile{TemplateID: "notice", TemplateVersion: 1, ProviderIdempotencyContract: "original-provider-key-v1"}}}}}
	selected, err := reconciliationConfiguration(c)
	if err != nil || selected == nil {
		t.Fatal("explicit retained notification profile rejected", err)
	}
	static := delivery.Template{ID: "notice", Version: 1, Channel: delivery.ChannelEmail, ContentType: "text/plain", Locale: "en", Body: "An ordinary notification.", MaxRenderedBytes: 1024}
	if err := selected.validateNotificationTemplates([]delivery.Template{static}); err != nil {
		t.Fatal("static ordinary notification rejected", err)
	}
	dynamic := static
	dynamic.RequiredVariables = []string{"content"}
	if err := selected.validateNotificationTemplates([]delivery.Template{dynamic}); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("dynamic template admitted to static notification profile", err)
	}
	if err := selected.validateNotificationTemplates(nil); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("missing selected template allowed retry", err)
	}
	c.Reconciliation.Providers[0].NotificationRetry.ProviderIdempotencyContract = ""
	if _, err := reconciliationConfiguration(c); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("empty provider contract enabled reconciliation retries", err)
	}
	if selected.providers[reconciliationProviderKey{"tenant", 1}].retry.spec.ProviderIdempotencyContract != "original-provider-key-v1" {
		t.Fatal("caller mutation changed retained notification contract")
	}
}

func TestTransientEvidenceRetainsDistinctQuerySchema(t *testing.T) {
	binding := cancellationTestBinding(t)
	request := receiptShape()
	request.IntentID, request.Status = delivery.IntentID(binding.RecordID), delivery.StateTransientFailure
	store := &receiptStore{deployment: "test", namespaceKey: [32]byte{1}}
	op := receiptOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	if _, err := newReceiptCommand(binding, request, 1, store); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("callback receipt schema accepted transient query evidence", err)
	}
	op = reconciliationOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	if _, err := newReconciliationCommand(binding, request, 1, 0, [32]byte{}, [32]byte{}, store); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("legacy reconciliation accepted transient query evidence", err)
	}
	op = ReconcileOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	command, err := newReconciliationQueryCommand(binding, request, 1, 0, [32]byte{}, [32]byte{}, store, reconciliationPrepared{request: [32]byte{1}, query: [32]byte{2}})
	if err != nil {
		t.Fatal("protected query shape lacks transient evidence", err)
	}
	legacy, _, _, err := decodeReconciliationQuery(command)
	if err != nil {
		t.Fatal(err)
	}
	_, observation, _, _, _, _, _, _, err := decodeReconciliationEvidence(legacy, queryEvidence)
	if err != nil || observation.Status != delivery.StateTransientFailure {
		t.Fatal("protected query changed no-success classification", err)
	}
	if _, _, _, _, _, _, _, _, err := decodeReconciliation(legacy); !errors.Is(err, delivery.ErrInvalidInput) {
		t.Fatal("legacy query decoding admitted transient evidence", err)
	}
}
