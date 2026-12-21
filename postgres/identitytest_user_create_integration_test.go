//go:build integration

package postgres

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// Reuse existing native fixture provisioning and actual creation Work. The
// target is never seeded with SQL. Existing audit/lifecycle test participants
// prove fixture transaction effects, not production provider interoperability.
func TestIdentitytestUserCreatePostgres(t *testing.T) {
	for _, label := range []string{"first", "independent"} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			ctx, pool, _ := newAccountAuthorityStore(t)
			if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`); err != nil {
				t.Fatal("existing fixture effect tables", err)
			}
			fixture := newProfileUpdateFixture(t, pool, []string{"https://profiles.example.invalid"})
			data, err := identitytest.NewUserFixtureData(t, identitytest.UserFixtureOptions{Name: "Synthetic created user " + label})
			if err != nil {
				t.Fatal(err)
			}
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			// These subject IDs deliberately recur across the two isolated
			// databases. Only the fixture owner establishes that isolation.
			binding := codecBinding()
			binding.CommandID, binding.TenantID, binding.UserID = command, "fixture-create-tenant", "created-fixture-user"
			binding.ActorID, binding.OperationID = identity.ActorID(binding.UserID), "identity.user.create"
			_, caller := queryInputs(binding)
			caller.PolicyRevision = 1
			original := identitytest.UserCreateRequest{
				CommandID: command, TenantID: binding.TenantID, UserID: binding.UserID,
				SchemaVersion: fixture.schema.Version, ActorScope: caller, CorrelationID: string(command),
				Fields: []identity.AttributeUpdate{{Name: "empty", Value: identity.AttributeValue{
					Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: data.Name},
				}}},
			}
			created, err := identitytest.IdentitytestUserCreate(t, ctx, fixture.creation, original)
			wantUser := identity.User{TenantID: original.TenantID, ID: original.UserID, Status: identity.StatusActive, Version: 1}
			if err != nil || created.CommandID != command || created.CommitOutcome != identity.CommitOutcomeCommitted || created.User != wantUser {
				t.Fatal("native user-create fixture failed", err)
			}
			assertOriginal := func() {
				t.Helper()
				got, err := fixture.repo.Get(ctx, identity.GetUserQuery{TenantID: original.TenantID, UserID: original.UserID})
				if err != nil || got != wantUser {
					t.Fatal("native directory lost the created aggregate", err)
				}
				record, err := fixture.repo.GetProfile(ctx, identity.ProfileQuery{TenantID: original.TenantID, UserID: original.UserID, Fields: []identity.FieldName{{Value: "empty"}}})
				if err != nil || record.User != wantUser || record.Profile.Version != 1 || !reflect.DeepEqual(record.Profile.AdditionalFields, original.Fields) {
					t.Fatal("native metadata changed or another fixture leaked", err)
				}
				var audits, effects int
				if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM public.identity_test_audits),(SELECT count(*) FROM public.identity_test_lifecycle)`).Scan(&audits, &effects); err != nil || audits != 1 || effects != 1 {
					t.Fatal("native creation repeated its fixture transaction effects", err)
				}
			}
			assertOriginal()
			replayed, err := identitytest.IdentitytestUserCreate(t, ctx, fixture.creation, original)
			if err != nil || replayed != created {
				t.Fatal("native exact creation replay changed its receipt", err)
			}
			assertOriginal()
			changed := original
			changed.Fields = append([]identity.AttributeUpdate(nil), original.Fields...)
			changed.Fields[0].Value.Scalar.String = "Synthetic changed command"
			conflicted, err := identitytest.IdentitytestUserCreate(t, ctx, fixture.creation, changed)
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || conflicted.CommitOutcome != identity.CommitOutcomeConflict || conflicted.User != (identity.User{}) {
				t.Fatal("native changed-input conflict was not preserved")
			}
			assertOriginal()
			recovered, err := fixture.creation.RecoverUserCreate(ctx, identity.UserCreateRecoveryRequest{
				CommandID: command, TenantID: original.TenantID, UserID: original.UserID, ActorScope: caller,
			})
			if err != nil || recovered != created {
				t.Fatal("original native recovery lost the helper's creation", err)
			}
			denied := original
			denied.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			denied.UserID = "denied-fixture-user"
			// Preserve the original caller scope: it does not authorize the
			// changed target, and the helper must not repair or replace it.
			refused, err := identitytest.IdentitytestUserCreate(t, ctx, fixture.creation, denied)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != "query_scope" || refused.CommitOutcome != identity.CommitOutcomeInvalid {
				t.Fatal("native mismatched-target scope rejection was not preserved")
			}
			if _, err := fixture.repo.Get(ctx, identity.GetUserQuery{TenantID: denied.TenantID, UserID: denied.UserID}); !errors.Is(err, identity.ErrUserAbsent) {
				t.Fatal("denied fixture created another user", err)
			}
			assertOriginal()
		})
	}
}
