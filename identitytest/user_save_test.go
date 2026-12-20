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

func TestIdentitytestUserSavePersistsOnlyNameAndPreservesRetry(t *testing.T) {
	service, fixture, req := newUserSaveFixture(t, true)
	originalImage := fixture.record.Profile.Image
	originalFields := slices.Clone(fixture.record.Profile.AdditionalFields)

	first, err := identitytest.IdentitytestUserSave(t, context.Background(), service, req)
	if err != nil || first.CommitOutcome != identity.CommitOutcomeCommitted || first.CommandID != req.IdempotencyKey || first.User.Name != req.Name || first.InvalidationVersion != req.ExpectedVersion+1 {
		t.Fatalf("native save result: %v, %v", first.CommitOutcome, err)
	}
	if first.User.ID != fixture.record.User.ID || first.User.TenantID != req.TenantID || first.User.Version != first.InvalidationVersion {
		t.Fatal("save failed to preserve the subject and aggregate version in the native result")
	}
	if fixture.record.Profile.Name != req.Name || fixture.record.User.Version != first.InvalidationVersion || fixture.record.User.Status != identity.StatusActive || fixture.record.Profile.Image != originalImage || !reflect.DeepEqual(fixture.record.Profile.AdditionalFields, originalFields) {
		t.Fatal("save failed to persist the isolated user name without changing other fields")
	}
	again, err := identitytest.IdentitytestUserSave(t, context.Background(), service, req)
	if err != nil || !reflect.DeepEqual(again, first) || fixture.record.User.Version != first.InvalidationVersion {
		t.Fatal("exact retry changed the persisted fixture or native result")
	}

	stale := req
	stale.IdempotencyKey, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	stale.Name = "Another synthetic name"
	got, err := identitytest.IdentitytestUserSave(t, context.Background(), service, stale)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || got.CommitOutcome != identity.CommitOutcomeConflict || fixture.record.Profile.Name != req.Name || fixture.record.User.Version != first.InvalidationVersion {
		t.Fatal("save replaced the caller's stale version instead of preserving the native conflict")
	}
}

func TestUserSaveRequestDisallowsImplicitDisclosure(t *testing.T) {
	_, _, req := newUserSaveFixture(t, true)
	if fmt.Sprintf("%+v", req) != "identitytest.UserSaveRequest([REDACTED])" {
		t.Fatal("fixture request was implicitly formatted")
	}
	if _, err := json.Marshal(req); err == nil {
		t.Fatal("fixture composition was serialized to JSON")
	}
	if _, err := req.MarshalText(); err == nil {
		t.Fatal("fixture composition was serialized to text")
	}
}

func TestIdentitytestUserSavePreservesNativeDenialAndUnknownOutcome(t *testing.T) {
	t.Run("denied by current policy", func(t *testing.T) {
		service, fixture, req := newUserSaveFixture(t, false)
		before := fixture.record.User
		got, err := identitytest.IdentitytestUserSave(t, context.Background(), service, req)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || got.CommitOutcome != identity.CommitOutcomeInvalid || fixture.record.User != before {
			t.Fatal("native denial was not preserved")
		}
	})
	t.Run("native commit reply lost", func(t *testing.T) {
		service, fixture, req := newUserSaveFixture(t, true)
		fixture.loseReply = true
		got, err := identitytest.IdentitytestUserSave(t, context.Background(), service, req)
		var unknown identity.UnknownCommitError
		if !errors.As(err, &unknown) || got.CommandID != req.IdempotencyKey || got.CommitOutcome != identity.CommitOutcomeUnknown || fixture.record.User.Version != req.ExpectedVersion+1 {
			t.Fatal("unknown native outcome was not preserved")
		}
		if fixture.record.Profile.Name != req.Name || fixture.writes != 1 {
			t.Fatal("unexpected write or implicit retry after an unknown outcome")
		}
	})
}

func TestIdentitytestUserSaveRejectsAbsentTestOwner(t *testing.T) {
	service, fixture, req := newUserSaveFixture(t, true)
	var typedNil *testing.T
	for _, owner := range []testing.TB{nil, typedNil} {
		got, err := identitytest.IdentitytestUserSave(owner, context.Background(), service, req)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "owner" || got.CommitOutcome != identity.CommitOutcomeInvalid || fixture.record.User.Version != req.ExpectedVersion {
			t.Fatal("save admitted a missing test owner")
		}
	}
}

// The native-profile store port below is a synthetic, per-test fixture. It
// observes the actual ProfileService command and result contract, not durable
// PostgreSQL behavior.
type userSaveFixture struct {
	record    identity.ProfileRecord
	command   *identity.ProfileUpdateCommand
	result    identity.CommandResult
	writes    int
	loseReply bool
}

func (f *userSaveFixture) GetProfile(_ context.Context, q identity.ProfileQuery) (identity.ProfileRecord, error) {
	if q.UserID != f.record.User.ID || q.TenantID != f.record.User.TenantID {
		return identity.ProfileRecord{}, identity.ErrUserAbsent
	}
	return f.record, nil
}

func (f *userSaveFixture) Execute(_ context.Context, c identity.Command) (identity.CommandResult, error) {
	command, ok := c.UpdateProfile()
	if !ok {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	if f.command != nil && f.command.Binding.CommandID == command.Binding.CommandID {
		if reflect.DeepEqual(*f.command, command) {
			return f.result, nil
		}
		return identity.CommandResult{Binding: command.Binding, Outcome: identity.CommitOutcomeConflict}, nil
	}
	if command.ExpectedVersion != f.record.User.Version {
		return identity.CommandResult{Binding: command.Binding, Outcome: identity.CommitOutcomeConflict}, nil
	}
	if command.Image != "" || len(command.AdditionalFields) != 0 {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	f.record.User.Version++
	f.record.Profile.Version = f.record.User.Version
	f.record.Profile.Name = command.Name
	profile := f.record.Profile
	f.command = &command
	f.result = identity.CommandResult{
		Binding: command.Binding, Outcome: identity.CommitOutcomeCommitted, User: f.record.User,
		Profile: &profile, ExpectedVersion: command.ExpectedVersion, AuditEventID: "fixture-profile-audit",
	}
	f.writes++
	if f.loseReply {
		return identity.CommandResult{Binding: command.Binding, Outcome: identity.CommitOutcomeUnknown}, identity.UnavailableError{}
	}
	return f.result, nil
}

func (f *userSaveFixture) Recover(_ context.Context, _ identity.RecoveryQuery) (identity.CommandResult, error) {
	return identity.CommandResult{}, identity.UnavailableError{}
}

type userSaveFixtureClock struct{}

func (userSaveFixtureClock) Now() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }

type userSaveFixtureDecision struct{ permitted bool }

func (d userSaveFixtureDecision) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	if d.permitted {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
}

func newUserSaveFixture(t *testing.T, permit bool) (*identity.ProfileService, *userSaveFixture, identitytest.UserSaveRequest) {
	t.Helper()
	const user identity.UserID = "fixture-user"
	const tenant identity.TenantID = "fixture-tenant"
	field := identity.FieldPolicy{
		Name: "nickname", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar,
		Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead,
		WriteAuthorization: identity.FieldWriteSelf, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1,
	}
	nickname := identity.AttributeUpdate{
		Name: field.Name,
		Value: identity.AttributeValue{
			Kind:   identity.AttributeString,
			Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Synthetic nickname"},
		},
	}
	fixture := &userSaveFixture{record: identity.ProfileRecord{
		User: identity.User{ID: user, TenantID: tenant, Status: identity.StatusActive, Version: 2},
		Profile: identity.UserProfile{
			ID: user, TenantID: tenant, Name: "Fixture Original", Image: "https://images.example.invalid/original.png", Version: 2,
			AdditionalFields: []identity.AttributeUpdate{nickname},
		},
	}}
	service, err := identity.NewProfileService(fixture, fixture, userSaveFixtureDecision{permit}, func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "fixture-profile", PolicyVersion: 1, Reason: "fixture-visible"}, nil
	}, identity.ProfileConfig{
		Fields: identity.UserCreationConfig{
			Query: identity.UserQueryConfig{
				Clock: userSaveFixtureClock{}, MaximumDuration: time.Second,
				PolicyID: "fixture-profile", PolicyVersion: 1, RedactionReasons: []identity.PolicyReason{"fixture-visible"},
				ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
					if id != user {
						return identity.InvalidInputError{Field: "user_id"}
					}
					return nil
				},
			},
			Schema: identity.AttributeSchema{ID: "fixture-schema", Version: 1, Fields: []identity.FieldPolicy{field}},
			Normalize: func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
				return value, nil
			},
			ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		},
		AllowedImageOrigins: []string{"https://images.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return service, fixture, identitytest.UserSaveRequest{
		TenantID: tenant,
		Context: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Tenant:  authorization.TenantID(tenant), Action: "identity.profile.update",
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
		}},
		IdempotencyKey: key, ExpectedVersion: 2, SchemaVersion: 1, Name: "Fixture Updated",
	}
}
