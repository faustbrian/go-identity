package identitytest_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// This synthetic unit-of-work observes the helper's checks, not PostgreSQL
// transaction durability. Native consumers must run the same helper themselves.
type profileWriteStore struct {
	userSaveFixture
	mode string
}

func (f *profileWriteStore) Execute(ctx context.Context, c identity.Command) (identity.CommandResult, error) {
	command, _ := c.UpdateProfile()
	if f.command != nil && command.Binding.CommandID == f.command.Binding.CommandID && f.mode == "replay writes" {
		f.record.User.Version++
		f.record.Profile.Version++
	}
	if command.ExpectedVersion != f.record.User.Version && (f.command == nil || command.Binding.CommandID != f.command.Binding.CommandID) {
		if f.mode == "stale writes" {
			f.record.Profile.Name = command.Name
		}
		return identity.CommandResult{Binding: command.Binding, Outcome: identity.CommitOutcomeNotCommitted}, nil
	}
	result, err := f.userSaveFixture.Execute(ctx, c)
	if f.mode == "commit not persisted" {
		f.record.Profile.Name = "Synthetic directory profile"
	}
	return result, err
}

func profileWriteFactory(t *testing.T, mode string) identitytest.StoreConformanceProfileWriteFactory {
	t.Helper()
	return func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, identitytest.UserSaveRequest, error) {
		if owner != t {
			t.Fatal("fixture received a different resource owner")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("fixture has no bounded context")
		}
		owner.TempDir()
		f := &profileWriteStore{mode: mode}
		f.loseReply = mode == "unknown commit"
		f.record = identity.ProfileRecord{User: seed.User, Profile: identity.UserProfile{ID: seed.User.ID, TenantID: seed.User.TenantID, Name: seed.Name, Image: seed.Image, Version: seed.User.Version}}
		field := identity.FieldPolicy{Name: "nickname", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSelf, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1}
		service, err := identity.NewProfileService(f, f, userSaveFixtureDecision{true}, func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "fixture-profile", PolicyVersion: 1, Reason: "fixture-visible"}, nil
		}, identity.ProfileConfig{Fields: identity.UserCreationConfig{
			Query: identity.UserQueryConfig{Clock: userSaveFixtureClock{}, MaximumDuration: time.Second, PolicyID: "fixture-profile", PolicyVersion: 1, RedactionReasons: []identity.PolicyReason{"fixture-visible"}, ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
				if id != seed.User.ID {
					return identity.InvalidInputError{Field: "user_id"}
				}
				return nil
			}},
			Schema: identity.AttributeSchema{ID: "fixture-schema", Version: 1, Fields: []identity.FieldPolicy{field}},
			Normalize: func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
				return value, nil
			},
			ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		}, AllowedImageOrigins: []string{"https://profiles.example.invalid"}})
		req := identitytest.UserSaveRequest{TenantID: seed.User.TenantID, Context: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(seed.User.ID)}, Tenant: authorization.TenantID(seed.User.TenantID), Action: "identity.profile.update", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(seed.User.ID)}}}, IdempotencyKey: seed.CommandID, ExpectedVersion: seed.User.Version, SchemaVersion: 1, Name: seed.UpdatedName}
		return service, f, req, err
	}
}

func TestIdentitytestStoreProfileWriteConformance(t *testing.T) {
	if err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), profileWriteFactory(t, "")); err != nil {
		t.Fatal(err)
	}
}

func TestIdentitytestStoreProfileWriteConformanceDetectsPersistenceMismatch(t *testing.T) {
	for _, mode := range []string{"commit not persisted", "replay writes", "stale writes"} {
		t.Run(mode, func(t *testing.T) {
			err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), profileWriteFactory(t, mode))
			if err == nil || err.Error() != "identitytest: profile write conformance primary snapshot mismatch" {
				t.Fatal("helper accepted an inconsistent stored profile")
			}
		})
	}
}

func TestIdentitytestStoreProfileWriteConformanceDoesNotRetryUnknownCommit(t *testing.T) {
	base := profileWriteFactory(t, "unknown commit")
	var store *profileWriteStore
	factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, identitytest.UserSaveRequest, error) {
		service, repo, req, err := base(owner, ctx, seed)
		store = repo.(*profileWriteStore)
		return service, repo, req, err
	}
	err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), factory)
	if err == nil || err.Error() != "identitytest: profile write conformance commit mismatch" || store.writes != 1 {
		t.Fatal("helper retried or accepted an unknown native outcome")
	}
}

func TestIdentitytestStoreProfileWriteConformanceRejectsWrongFixtureRequest(t *testing.T) {
	base := profileWriteFactory(t, "")
	var store *profileWriteStore
	factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, identitytest.UserSaveRequest, error) {
		service, repo, req, err := base(owner, ctx, seed)
		store = repo.(*profileWriteStore)
		req.Name = "Different synthetic intent"
		return service, repo, req, err
	}
	if err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), factory); err == nil || store.writes != 0 {
		t.Fatal("helper wrote through a fixture request that did not match its seed")
	}
}

func TestIdentitytestStoreProfileWriteConformanceKeepsFactoryCleanupOwner(t *testing.T) {
	cleaned := false
	t.Run("partial factory setup", func(t *testing.T) {
		factory := func(owner testing.TB, _ context.Context, _ identitytest.StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, identitytest.UserSaveRequest, error) {
			owner.Cleanup(func() { cleaned = true })
			return nil, nil, identitytest.UserSaveRequest{}, errors.New("partial setup failed")
		}
		if err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), factory); err == nil {
			t.Fatal("partial factory accepted")
		}
	})
	if !cleaned {
		t.Fatal("partial fixture cleanup did not run at the owning test boundary")
	}
}

func ExampleIdentitytestStoreProfileWriteConformance() {
	check := func(t testing.TB, factory identitytest.StoreConformanceProfileWriteFactory) {
		if err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), factory); err != nil {
			t.Fatal(err)
		}
	}
	_ = check
}

func TestIdentitytestStoreProfileWriteConformanceRejectsInvalidSetup(t *testing.T) {
	var nilOwner *testing.T
	for _, owner := range []testing.TB{nil, nilOwner} {
		if err := identitytest.IdentitytestStoreProfileWriteConformance(owner, t.Context(), profileWriteFactory(t, "")); err == nil {
			t.Fatal("missing test owner accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	factory := func(testing.TB, context.Context, identitytest.StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, identitytest.UserSaveRequest, error) {
		called = true
		return nil, nil, identitytest.UserSaveRequest{}, errors.New("private fixture detail")
	}
	if err := identitytest.IdentitytestStoreProfileWriteConformance(t, ctx, factory); !errors.Is(err, context.Canceled) || called {
		t.Fatal("canceled profile acquired a store")
	}
	if err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), factory); err == nil || strings.Contains(err.Error(), "private fixture detail") {
		t.Fatal("fixture failure escaped without a fixed diagnostic")
	}
}
