package identitytest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// StoreConformanceProfileWriteSeed describes one disposable ordinary profile
// aggregate and a name-only update. IDs are independently generated per call.
// Image is inert stored data, never a URL to fetch. Neither the seed nor its
// command IDs confer authentication or write authority.
type StoreConformanceProfileWriteSeed struct {
	StoreConformanceProfileSeed
	UpdatedName    string
	CommandID      identity.CommandID
	StaleCommandID identity.CommandID
}

// StoreConformanceProfileWriteFactory provisions exactly the supplied initial
// aggregate in a fresh test-owned store and returns its existing service,
// primary repository, and supported name-update request. The request supplies
// the fixture's original trusted context/schema and the seed's tenant, first
// command ID, initial expected version and updated name. No credentials or real
// accounts may be provisioned. The service and repository must share the same
// native unit of work/store and disclose the synthetic name and image.
// Register each acquired resource's cleanup immediately with owner.Cleanup;
// cleanup needs its own bounded lifetime even after partial setup/cancellation.
// The toolkit cannot establish isolation of a caller-supplied fixture.
type StoreConformanceProfileWriteFactory func(owner testing.TB, ctx context.Context, seed StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, UserSaveRequest, error)

// IdentitytestStoreProfileWriteConformance checks one synthetic name commit,
// identical replay and fresh stale-version NotCommitted outcome through the
// existing ProfileService. Primary reads must preserve the initial image and
// structural fields, increment version once and remain unchanged on replay
// and stale refusal. This is not arbitrary transaction/rollback control.
// The caller owns service/store setup and cleanup. Operations share a minute
// bound or earlier caller/test-owner cancellation. Errors are fixed diagnostic
// mismatches or cancellation, never private dependency output. Fail the owning
// test on any error; an unknown outcome is not retried or treated as rollback.
func IdentitytestStoreProfileWriteConformance(owner testing.TB, ctx context.Context, factory StoreConformanceProfileWriteFactory) error {
	if !testing.Testing() || storeConformanceNil(owner) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if storeConformanceNil(ctx) || factory == nil {
		return identity.InvalidInputError{Field: "store_profile_write_conformance_configuration"}
	}
	ownerContext := owner.Context()
	if err := ownerContext.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	stopOwnerCancellation := context.AfterFunc(ownerContext, cancel)
	defer stopOwnerCancellation()
	if err := ctx.Err(); err != nil {
		return err
	}
	profile, err := newStoreConformanceProfileSeed()
	if err != nil {
		return err
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		return err
	}
	staleID, err := identity.NewCommandID()
	if err != nil {
		return err
	}
	if commandID == staleID {
		return errors.New("identitytest: profile write conformance seed collision")
	}
	seed := StoreConformanceProfileWriteSeed{
		StoreConformanceProfileSeed: profile,
		UpdatedName:                 "Synthetic updated profile",
		CommandID:                   commandID,
		StaleCommandID:              staleID,
	}
	service, repo, req, err := factory(owner, ctx, seed)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || service == nil || storeConformanceNil(repo) {
		return errors.New("identitytest: profile write conformance fixture setup failed")
	}
	requestMatchesSeed := req.TenantID == seed.User.TenantID && req.IdempotencyKey == seed.CommandID &&
		req.ExpectedVersion == seed.User.Version && req.Name == seed.UpdatedName &&
		req.SchemaVersion > 0 && string(req.Context.Request.Subject.ID) == string(seed.User.ID)
	if !requestMatchesSeed {
		return errors.New("identitytest: profile write conformance fixture request mismatch")
	}
	expected := identity.ProfileRecord{
		User: seed.User,
		Profile: identity.UserProfile{
			ID: seed.User.ID, TenantID: seed.User.TenantID,
			Name: seed.Name, Image: seed.Image, Version: seed.User.Version,
		},
	}
	if err := checkProfileWriteSnapshot(ctx, repo, expected); err != nil {
		return err
	}
	first, err := IdentitytestUserSave(owner, ctx, service, req)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	expected.User.Version++
	expected.Profile.Version++
	expected.Profile.Name = seed.UpdatedName
	if err != nil || first.CommitOutcome != identity.CommitOutcomeCommitted || first.CommandID != seed.CommandID || first.InvalidationVersion != expected.User.Version || !profileWriteMatches(first.User, expected.Profile) {
		return errors.New("identitytest: profile write conformance commit mismatch")
	}
	if err := checkProfileWriteSnapshot(ctx, repo, expected); err != nil {
		return err
	}
	replay, err := IdentitytestUserSave(owner, ctx, service, req)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || !reflect.DeepEqual(replay, first) {
		return errors.New("identitytest: profile write conformance replay mismatch")
	}
	if err := checkProfileWriteSnapshot(ctx, repo, expected); err != nil {
		return err
	}
	stale := req
	stale.IdempotencyKey = seed.StaleCommandID
	stale.Name = "Synthetic stale profile"
	refused, err := IdentitytestUserSave(owner, ctx, service, stale)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	var notCommitted identity.NotCommittedError
	if !errors.As(err, &notCommitted) || refused.CommandID != seed.StaleCommandID || refused.CommitOutcome != identity.CommitOutcomeNotCommitted || refused.InvalidationVersion != 0 || !reflect.DeepEqual(refused.User, identity.UserProfile{}) {
		return errors.New("identitytest: profile write conformance stale outcome mismatch")
	}
	return checkProfileWriteSnapshot(ctx, repo, expected)
}

func checkProfileWriteSnapshot(ctx context.Context, repo identity.ProfileRepository, expected identity.ProfileRecord) error {
	actual, err := repo.GetProfile(ctx, identity.ProfileQuery{TenantID: expected.User.TenantID, UserID: expected.User.ID, Fields: []identity.FieldName{{Value: "name"}, {Value: "image"}}})
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || actual.User != expected.User || !profileWriteMatches(actual.Profile, expected.Profile) {
		return errors.New("identitytest: profile write conformance primary snapshot mismatch")
	}
	return nil
}

func profileWriteMatches(actual, expected identity.UserProfile) bool {
	return actual.ID == expected.ID && actual.TenantID == expected.TenantID &&
		actual.Name == expected.Name && actual.Image == expected.Image &&
		actual.Version == expected.Version && len(actual.AdditionalFields) == 0
}
