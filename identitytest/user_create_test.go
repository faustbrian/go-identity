package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestUserCreatePreservesNativeSubmission(t *testing.T) {
	service, port, request := userCreateFixture(t, true)
	before := identity.UserCreateRequest(request)
	before.Fields = slices.Clone(request.Fields)
	before.ActorScope = request.ActorScope.Clone()
	got, err := identitytest.IdentitytestUserCreate(t, t.Context(), service, request)
	if err != nil || got.CommitOutcome != identity.CommitOutcomeCommitted || got.CommandID != request.CommandID || got.User != (identity.User{TenantID: request.TenantID, ID: request.UserID, Status: identity.StatusActive, Version: 1}) || port.calls != 1 {
		t.Fatal("helper changed the native creation result or submission count", err)
	}
	spec, ok := port.command.CreateUser()
	if !ok || spec.Binding.CommandID != request.CommandID || spec.Binding.TenantID != request.TenantID || spec.Binding.UserID != request.UserID || spec.Binding.ActorID != identity.ActorID(request.ActorScope.Request.Subject.ID) || spec.Binding.CorrelationID != request.CorrelationID || !reflect.DeepEqual(spec.Attributes, request.Fields) || !reflect.DeepEqual(identity.UserCreateRequest(request), before) {
		t.Fatal("helper replaced original identity, fields, actor or correlation")
	}
}

func TestIdentitytestUserCreatePreservesNativeDenialCancellationAndUnknown(t *testing.T) {
	t.Run("current authorization denial", func(t *testing.T) {
		service, port, request := userCreateFixture(t, false)
		got, err := identitytest.IdentitytestUserCreate(t, t.Context(), service, request)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || got.CommitOutcome != identity.CommitOutcomeInvalid || port.calls != 0 {
			t.Fatal("denied fixture reached storage or changed the native outcome")
		}
	})
	t.Run("native validation", func(t *testing.T) {
		service, port, request := userCreateFixture(t, true)
		request.SchemaVersion = 0
		got, err := identitytest.IdentitytestUserCreate(t, t.Context(), service, request)
		if err == nil || got.CommitOutcome != identity.CommitOutcomeInvalid || port.calls != 0 {
			t.Fatal("helper bypassed native schema validation")
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		service, port, request := userCreateFixture(t, true)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, err := identitytest.IdentitytestUserCreate(t, ctx, service, request)
		if !errors.Is(err, context.Canceled) || got.CommitOutcome != identity.CommitOutcomeInvalid || port.calls != 0 {
			t.Fatal("canceled fixture submitted or invented a durable result")
		}
	})
	t.Run("unknown is not retried", func(t *testing.T) {
		service, port, request := userCreateFixture(t, true)
		port.unknown = true
		got, err := identitytest.IdentitytestUserCreate(t, t.Context(), service, request)
		var unknown identity.UnknownCommitError
		if !errors.As(err, &unknown) || got.CommandID != request.CommandID || got.CommitOutcome != identity.CommitOutcomeUnknown || got.User != (identity.User{}) || port.calls != 1 {
			t.Fatal("unknown native creation was retried or relabeled")
		}
	})
}

func TestIdentitytestUserCreateParallelIsolation(t *testing.T) {
	for range 16 {
		t.Run("independent fixture", func(t *testing.T) {
			t.Parallel()
			service, port, request := userCreateFixture(t, true)
			got, err := identitytest.IdentitytestUserCreate(t, t.Context(), service, request)
			if err != nil || got.User.ID != request.UserID || got.CommandID != request.CommandID || port.calls != 1 {
				t.Fatal("parallel fixture observed another submission", err)
			}
		})
	}
}

func TestIdentitytestUserCreateRequiresOwnerAndRedactsCustody(t *testing.T) {
	service, port, request := userCreateFixture(t, true)
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		got, err := identitytest.IdentitytestUserCreate(owner, t.Context(), service, request)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "owner" || got != (identity.UserCreateResult{}) || port.calls != 0 {
			t.Fatal("missing test owner reached native creation")
		}
	}
	if fmt.Sprintf("%#v", request) != "identitytest.UserCreateRequest([REDACTED])" {
		t.Fatal("creation request disclosed trusted fixture custody")
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("creation request allowed implicit JSON disclosure")
	}
	if _, err := request.MarshalText(); err == nil {
		t.Fatal("creation request allowed implicit text disclosure")
	}
}

func TestIdentitytestUserCreatePreservesMissingNativeComposition(t *testing.T) {
	service, port, request := userCreateFixture(t, true)
	for _, call := range []struct {
		ctx     context.Context
		service *identity.UserCreationService
	}{
		{nil, service},
		{t.Context(), nil},
	} {
		got, err := identitytest.IdentitytestUserCreate(t, call.ctx, call.service, request)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "creation_context" || got != (identity.UserCreateResult{}) || port.calls != 0 {
			t.Fatal("helper replaced the missing native composition outcome")
		}
	}
}

// Only the deliberate durable UnitOfWork port is recorded here. Real
// Coordinator persistence/replay is exercised by the native consumer, not by
// an invented in-memory command store or this submission-count observation.
type userCreateSubmission struct {
	command identity.Command
	calls   int
	unknown bool
}

func (p *userCreateSubmission) Execute(_ context.Context, command identity.Command) (identity.CommandResult, error) {
	p.command, p.calls = command, p.calls+1
	spec, ok := command.CreateUser()
	if !ok {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	if p.unknown {
		return identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeUnknown}, identity.UnavailableError{}
	}
	return identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, User: identity.User{TenantID: spec.Binding.TenantID, ID: spec.Binding.UserID, Status: spec.Status, Version: 1}, AuditEventID: "synthetic-create-audit"}, nil
}

func (*userCreateSubmission) Recover(context.Context, identity.RecoveryQuery) (identity.CommandResult, error) {
	return identity.CommandResult{}, identity.UnavailableError{}
}

func userCreateFixture(t *testing.T, permit bool) (*identity.UserCreationService, *userCreateSubmission, identitytest.UserCreateRequest) {
	t.Helper()
	port := &userCreateSubmission{}
	field := identity.FieldPolicy{
		Name: "name", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar,
		Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead,
		WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1,
	}
	redact := func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "fixture-create", PolicyVersion: 1, Reason: "fixture-visible"}, nil
	}
	config := identity.UserCreationConfig{
		Query: identity.UserQueryConfig{
			Clock: userSaveFixtureClock{}, MaximumDuration: time.Second,
			PolicyID: "fixture-create", PolicyVersion: 1, RedactionReasons: []identity.PolicyReason{"fixture-visible"},
			ValidateCanonicalUserID: func(context.Context, identity.UserID) error { return nil },
		},
		Schema: identity.AttributeSchema{ID: "fixture-user-create", Version: 1, Fields: []identity.FieldPolicy{field}},
		Normalize: func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
			return value, nil
		},
		ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
	}
	service, err := identity.NewUserCreationService(port, userSaveFixtureDecision{permit}, redact, config)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	return service, port, identitytest.UserCreateRequest{
		CommandID: command, TenantID: "fixture-create-tenant", UserID: identity.UserID(user),
		SchemaVersion: 1, CorrelationID: string(command),
		Fields: []identity.AttributeUpdate{{Name: "name", Value: identity.AttributeValue{
			Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Synthetic created user"},
		}}},
		ActorScope: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "fixture-create-service"},
			Tenant:  "fixture-create-tenant", Action: "identity.user.create",
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
		}},
	}
}
